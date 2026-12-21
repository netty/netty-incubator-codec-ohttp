/*
 * Copyright 2023 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#include "netty_jni_util.h"
#include "netty_incubator_codec_ohttp_hpke_boringssl.h"

#include <openssl/hpke.h>
#include <openssl/aead.h>
#include <openssl/err.h>
#include <openssl/hkdf.h>
#include <openssl/mem.h>

// Add define if NETTY_OHTTP_HPKE_BORINGSSL_BUILD_STATIC is defined so it is picked up in netty_jni_util.c
#ifdef NETTY_OHTTP_HPKE_BORINGSSL_BUILD_STATIC
#define NETTY_JNI_UTIL_BUILD_STATIC
#endif

#define STATICALLY_CLASSNAME "io/netty/incubator/codec/hpke/boringssl/BoringSSLNativeStaticallyReferencedJniMethods"
#define BORINGSSL_CLASSNAME "io/netty/incubator/codec/hpke/boringssl/BoringSSL"
#define LIBRARYNAME "netty_incubator_codec_ohttp_hpke_boringssl"

static char const* staticPackagePrefix = NULL;

static jbyteArray to_byte_array(JNIEnv* env, int result, const uint8_t* data, size_t out_len) {
    if (result == 1) {
        jbyteArray array = (*env)->NewByteArray(env, out_len);
        if (array == NULL) {
            return NULL;
        }
        (*env)->SetByteArrayRegion (env, array, 0, out_len, (jbyte *) data);
        return array;
    }
    return NULL;
}

// Almost all byte[] we handle are small (keys, nonces, info strings, ...). GetByteArrayElements(...) will malloc, copy
// and free on HotSpot for each of them, so we copy into a buffer on the stack via GetByteArrayRegion(...) instead and
// only fall back to the heap if the data does not fit.
#define NATIVE_BYTES_STACK_SIZE 256

typedef struct {
    // data may point into stack, so the struct must not be copied.
    uint8_t stack[NATIVE_BYTES_STACK_SIZE];
    uint8_t* data;
    size_t len;
} native_bytes;

static void native_bytes_init(native_bytes* bytes) {
    bytes->data = NULL;
    bytes->len = 0;
}

// Make room for len bytes. Returns 1 on success and 0 if the memory could not be allocated.
static int native_bytes_alloc(native_bytes* bytes, size_t len) {
    if (len <= NATIVE_BYTES_STACK_SIZE) {
        bytes->data = bytes->stack;
    } else {
        bytes->data = (uint8_t*) malloc(len);
        if (bytes->data == NULL) {
            bytes->len = 0;
            return 0;
        }
    }
    bytes->len = len;
    return 1;
}

static void native_bytes_free(native_bytes* bytes) {
    if (bytes->data != NULL && bytes->data != bytes->stack) {
        free(bytes->data);
    }
    bytes->data = NULL;
    bytes->len = 0;
}

// Same as native_bytes_free(...) but zeroes the memory first. Use this for everything that contains secret material.
static void native_bytes_cleanse_and_free(native_bytes* bytes) {
    if (bytes->data != NULL) {
        OPENSSL_cleanse(bytes->data, bytes->len);
    }
    native_bytes_free(bytes);
}

// Copy the content of the byte[] into bytes. Returns 1 on success and 0 on failure, in which case an exception may be
// pending. Must be paired with native_bytes_free(...) even if this returns 0.
static int native_bytes_load(JNIEnv* env, jbyteArray array, native_bytes* bytes) {
    jsize len = (*env)->GetArrayLength(env, array);
    if (!native_bytes_alloc(bytes, (size_t) len)) {
        return 0;
    }
    if (len > 0) {
        (*env)->GetByteArrayRegion(env, array, 0, len, (jbyte*) bytes->data);
        if ((*env)->ExceptionCheck(env)) {
            return 0;
        }
    }
    return 1;
}

// BoringSSL records the reason for every failed call in a thread-local error queue. We never look at it (callers only
// get told that the call failed), so it would just keep stale entries around for the thread to trip over later, and
// failed open(...) calls on attacker controlled input would keep filling it. Drop the entries once a call failed.
static int clear_error_if_failed(int result) {
    if (result != 1) {
        ERR_clear_error();
    }
    return result;
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_x25519_hkdf_sha256(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_hpke_x25519_hkdf_sha256();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_xwing(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_hpke_xwing();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_mlkem768(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_hpke_mlkem768();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_mlkem1024(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_hpke_mlkem1024();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_hkdf_sha256(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_hpke_hkdf_sha256();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_aes_128_gcm(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_hpke_aes_128_gcm();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_aes_256_gcm(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_hpke_aes_256_gcm();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_chacha20_poly1305(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_hpke_chacha20_poly1305();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_aead_aes_128_gcm(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_aead_aes_128_gcm();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_aead_aes_256_gcm(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_aead_aes_256_gcm();
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_aead_chacha20_poly1305(JNIEnv* env, jclass clazz) {
    return (jlong) EVP_aead_chacha20_poly1305();
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_DEFAULT_TAG_LENGTH(JNIEnv* env, jclass clazz) {
    return (jint) EVP_AEAD_DEFAULT_TAG_LENGTH;
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_new(JNIEnv* env, jclass clazz) {
    EVP_HPKE_CTX *ctx = EVP_HPKE_CTX_new();
    if (ctx == NULL) {
        ERR_clear_error();
        return -1;
    }
    return (jlong) ctx;
}

static void netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_cleanup(JNIEnv* env, jclass clazz, jlong ctx) {
    EVP_HPKE_CTX_cleanup((EVP_HPKE_CTX *) ctx);
}

static void netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_free(JNIEnv* env, jclass clazz, jlong ctx) {
    EVP_HPKE_CTX_free((EVP_HPKE_CTX *) ctx);
}

static jbyteArray netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_setup_sender(
        JNIEnv* env, jclass clazz, jlong ctx, jlong kem, jlong kdf, jlong aead,
        jbyteArray peer_public_key_bytes, jbyteArray info_bytes) {
    uint8_t out_enc[EVP_HPKE_MAX_ENC_LENGTH];
    size_t out_enc_len = 0;
    native_bytes peer_public_key;
    native_bytes info;
    jbyteArray result = NULL;

    native_bytes_init(&peer_public_key);
    native_bytes_init(&info);

    if (!native_bytes_load(env, peer_public_key_bytes, &peer_public_key) ||
            !native_bytes_load(env, info_bytes, &info)) {
        goto cleanup;
    }
    int res = EVP_HPKE_CTX_setup_sender((EVP_HPKE_CTX *) ctx, (uint8_t *) out_enc, &out_enc_len, EVP_HPKE_MAX_ENC_LENGTH,
                                           (const EVP_HPKE_KEM *) kem, (const EVP_HPKE_KDF *) kdf,  (const EVP_HPKE_AEAD *) aead,
                                           peer_public_key.data, peer_public_key.len, info.data, info.len);
    clear_error_if_failed(res);
    result = to_byte_array(env, res, (const uint8_t *) out_enc, out_enc_len);

cleanup:
    native_bytes_free(&peer_public_key);
    native_bytes_free(&info);
    return result;
}

static jbyteArray netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_setup_sender_with_seed_for_testing(
        JNIEnv* env, jclass clazz, jlong ctx, jlong kem, jlong kdf, jlong aead,
        jbyteArray peer_public_key_bytes, jbyteArray info_bytes, jbyteArray seed_bytes) {
    uint8_t out_enc[EVP_HPKE_MAX_ENC_LENGTH];
    size_t out_enc_len = 0;
    native_bytes peer_public_key;
    native_bytes info;
    native_bytes seed;
    jbyteArray result = NULL;

    native_bytes_init(&peer_public_key);
    native_bytes_init(&info);
    native_bytes_init(&seed);

    if (!native_bytes_load(env, peer_public_key_bytes, &peer_public_key) ||
            !native_bytes_load(env, info_bytes, &info) ||
            !native_bytes_load(env, seed_bytes, &seed)) {
        goto cleanup;
    }
    int res = EVP_HPKE_CTX_setup_sender_with_seed_for_testing((EVP_HPKE_CTX *) ctx,  (uint8_t *) out_enc, &out_enc_len, EVP_HPKE_MAX_ENC_LENGTH,
                                           (const EVP_HPKE_KEM *) kem, (const EVP_HPKE_KDF *) kdf,  (const EVP_HPKE_AEAD *) aead,
                                           peer_public_key.data, peer_public_key.len, info.data, info.len,
                                           seed.data, seed.len);
    clear_error_if_failed(res);
    result = to_byte_array(env, res, (const uint8_t *) out_enc, out_enc_len);

cleanup:
    native_bytes_free(&peer_public_key);
    native_bytes_free(&info);
    native_bytes_cleanse_and_free(&seed);
    return result;
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_setup_recipient(
        JNIEnv* env, jclass clazz, jlong ctx, jlong key, jlong kdf,
                                                    jlong aead, jbyteArray enc_bytes,
                                                    jbyteArray info_bytes) {
    native_bytes enc;
    native_bytes info;
    int result = -1;

    native_bytes_init(&enc);
    native_bytes_init(&info);

    if (!native_bytes_load(env, enc_bytes, &enc) ||
            !native_bytes_load(env, info_bytes, &info)) {
        goto cleanup;
    }
    result = EVP_HPKE_CTX_setup_recipient((EVP_HPKE_CTX *) ctx, (const EVP_HPKE_KEY *) key, (const EVP_HPKE_KDF *)kdf,
                                               (const EVP_HPKE_AEAD *) aead, enc.data, enc.len, info.data, info.len);
    clear_error_if_failed(result);

cleanup:
    native_bytes_free(&enc);
    native_bytes_free(&info);
    return result;
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_open(
        JNIEnv* env, jclass clazz, jlong ctx, jlong out,
        jint max_out_len, jlong in, jint in_len, jlong ad, jint ad_len) {
    size_t out_len;

    int result = EVP_HPKE_CTX_open((EVP_HPKE_CTX *) ctx, (uint8_t *) out, &out_len, (size_t) max_out_len,
                                   (const uint8_t *) in, (size_t) in_len, (const uint8_t *) ad, (size_t) ad_len);
    clear_error_if_failed(result);
    return result == 1 ? (jint) out_len : -1;
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_seal(
        JNIEnv* env, jclass clazz, jlong ctx, jlong out,
        jint max_out_len, jlong in, jint in_len, jlong ad, jint ad_len) {
    size_t out_len;

    int result = EVP_HPKE_CTX_seal((EVP_HPKE_CTX *) ctx, (uint8_t *) out, &out_len, (size_t) max_out_len,
                                   (const uint8_t *) in, (size_t) in_len, (const uint8_t *) ad, (size_t) ad_len);
    clear_error_if_failed(result);

    return result == 1 ? (jint) out_len : -1;
}

static jbyteArray netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_export(
        JNIEnv* env, jclass clazz, jlong ctx,
        jint secret_len, jbyteArray context_array) {
    native_bytes context;
    native_bytes out;
    jbyteArray result = NULL;

    native_bytes_init(&context);
    native_bytes_init(&out);

    if (secret_len < 0 ||
            !native_bytes_load(env, context_array, &context) ||
            !native_bytes_alloc(&out, (size_t) secret_len)) {
        goto cleanup;
    }
    int res = EVP_HPKE_CTX_export((const EVP_HPKE_CTX *) ctx, out.data, out.len, context.data, context.len);
    clear_error_if_failed(res);
    result = to_byte_array(env, res, out.data, out.len);

cleanup:
    native_bytes_free(&context);
    native_bytes_cleanse_and_free(&out);
    return result;
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_kdf(JNIEnv* env, jclass clazz, jlong ctx) {
    return (jlong) EVP_HPKE_CTX_kdf((const EVP_HPKE_CTX *) ctx);
}


static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_max_overhead(JNIEnv* env, jclass clazz, jlong ctx) {
    return (jint) EVP_HPKE_CTX_max_overhead((EVP_HPKE_CTX *) ctx);
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_new(JNIEnv* env, jclass clazz) {
    EVP_HPKE_KEY *key = EVP_HPKE_KEY_new();
    if (key == NULL) {
        ERR_clear_error();
        return -1;
    }
    return (jlong) key;
}

static void netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_free(JNIEnv* env, jclass clazz, jlong key) {
    EVP_HPKE_KEY_free((EVP_HPKE_KEY *) key);
}

static void netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_cleanup(JNIEnv* env, jclass clazz, jlong key) {
    EVP_HPKE_KEY_cleanup((EVP_HPKE_KEY *) key);
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_generate(JNIEnv* env, jclass clazz, jlong key, jlong kem) {
    return (jint) clear_error_if_failed(EVP_HPKE_KEY_generate((EVP_HPKE_KEY *) key, (const EVP_HPKE_KEM *) kem));
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_init(JNIEnv* env, jclass clazz, jlong key, jlong kem, jbyteArray priv_key_array) {
    native_bytes priv_key;
    int result = -1;

    native_bytes_init(&priv_key);

    if (!native_bytes_load(env, priv_key_array, &priv_key)) {
        goto cleanup;
    }
    result = EVP_HPKE_KEY_init((EVP_HPKE_KEY *) key, (const EVP_HPKE_KEM *) kem, priv_key.data, priv_key.len);
    clear_error_if_failed(result);

cleanup:
    native_bytes_cleanse_and_free(&priv_key);
    return (jint) result;
}

static jbyteArray netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_public_key(JNIEnv* env, jclass clazz, jlong key) {
    uint8_t out[EVP_HPKE_MAX_PUBLIC_KEY_LENGTH];
    size_t out_len = 0;

    int result = EVP_HPKE_KEY_public_key((const EVP_HPKE_KEY *) key,  (uint8_t *) out, &out_len, EVP_HPKE_MAX_PUBLIC_KEY_LENGTH);
    clear_error_if_failed(result);
    return to_byte_array(env, result, (const uint8_t *) out, out_len);
}

static jbyteArray netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_private_key(JNIEnv* env, jclass clazz, jlong key) {
    uint8_t out[EVP_HPKE_MAX_PRIVATE_KEY_LENGTH];
    size_t out_len = 0;

    int result = EVP_HPKE_KEY_private_key((const EVP_HPKE_KEY *) key, (uint8_t *) out, &out_len, EVP_HPKE_MAX_PRIVATE_KEY_LENGTH);
    clear_error_if_failed(result);
    jbyteArray array = to_byte_array(env, result, (const uint8_t *) out, out_len);
    OPENSSL_cleanse(out, sizeof(out));
    return array;
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEM_public_key_len(JNIEnv* env, jclass clazz, jlong kem) {
    return (jint) EVP_HPKE_KEM_public_key_len((EVP_HPKE_KEM *) kem);
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_memory_address(JNIEnv* env, jclass clazz, jobject buffer) {
    return (jlong) (*env)->GetDirectBufferAddress(env, buffer);
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_key_length(JNIEnv* env, jclass clazz, jlong aead) {
    return (jint) EVP_AEAD_key_length((EVP_AEAD *) aead);
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_nonce_length(JNIEnv* env, jclass clazz, jlong aead) {
    return (jint) EVP_AEAD_nonce_length((EVP_AEAD *) aead);
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_max_overhead(JNIEnv* env, jclass clazz, jlong aead) {
    return (jint) EVP_AEAD_max_overhead((EVP_AEAD *) aead);
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_new(JNIEnv* env, jclass clazz, jlong aead, jbyteArray key_array, jint tag_len) {
    native_bytes key;
    EVP_AEAD_CTX* ctx = NULL;

    native_bytes_init(&key);

    if (!native_bytes_load(env, key_array, &key)) {
        goto cleanup;
    }
    ctx = EVP_AEAD_CTX_new((const EVP_AEAD *) aead, key.data, key.len, (size_t) tag_len);
    if (ctx == NULL) {
        ERR_clear_error();
    }

cleanup:
    native_bytes_cleanse_and_free(&key);
    if (ctx == NULL) {
        return -1;
    }
    return (jlong) ctx;
}

static void netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_cleanup(JNIEnv* env, jclass clazz, jlong ctx) {
    EVP_AEAD_CTX_cleanup((EVP_AEAD_CTX *) ctx);
}

static void netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_free(JNIEnv* env, jclass clazz, jlong ctx) {
    EVP_AEAD_CTX_free((EVP_AEAD_CTX *) ctx);
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_seal(JNIEnv* env, jclass clazz, jlong ctx,
                                                                         jlong out, jint max_out_len, jlong nonce, jint nonce_len,
                                                                         jlong in, jint in_len, jlong ad, jint ad_len) {

    size_t out_len;
    int result = EVP_AEAD_CTX_seal((const EVP_AEAD_CTX *) ctx, (uint8_t *) out, &out_len, (size_t) max_out_len,
                                   (const uint8_t *) nonce, (size_t) nonce_len,
                                   (const uint8_t *) in, (size_t) in_len,
                                   (const uint8_t *) ad, (size_t) ad_len);
    clear_error_if_failed(result);

    return result == 1 ? (jint) out_len : -1;
}

static jint netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_open(JNIEnv* env, jclass clazz, jlong ctx,
                                                                         jlong out, jint max_out_len, jlong nonce, jint nonce_len,
                                                                         jlong in, jint in_len, jlong ad, jint ad_len) {

    size_t out_len;
    int result = EVP_AEAD_CTX_open((const EVP_AEAD_CTX *) ctx, (uint8_t *) out,  &out_len, (size_t) max_out_len,
                                   (const uint8_t *) nonce, (size_t) nonce_len,
                                   (const uint8_t *) in, (size_t) in_len,
                                   (const uint8_t *) ad, (size_t) ad_len);
    clear_error_if_failed(result);

    return result == 1 ? (jint) out_len : -1;
}

static jlong netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KDF_hkdf_md(JNIEnv* env, jclass clazz, jlong kdf) {
    return (jlong) EVP_HPKE_KDF_hkdf_md((const EVP_HPKE_KDF *) kdf);
}

static jbyteArray netty_incubator_codec_ohttp_hpke_boringssl_HKDF_extract(JNIEnv* env, jclass clazz, jlong digest, jbyteArray secret_array, jbyteArray salt_array) {
    uint8_t out_key[EVP_MAX_MD_SIZE];
    size_t out_len = 0;
    native_bytes secret;
    native_bytes salt;
    jbyteArray result = NULL;

    native_bytes_init(&secret);
    native_bytes_init(&salt);

    if (!native_bytes_load(env, secret_array, &secret) ||
            !native_bytes_load(env, salt_array, &salt)) {
        goto cleanup;
    }
    int res = HKDF_extract(out_key, &out_len, (const EVP_MD *) digest, secret.data, secret.len, salt.data, salt.len);
    clear_error_if_failed(res);
    result = to_byte_array(env, res, (const uint8_t *) out_key, out_len);

cleanup:
    native_bytes_cleanse_and_free(&secret);
    native_bytes_free(&salt);
    OPENSSL_cleanse(out_key, sizeof(out_key));
    return result;
}

static jbyteArray netty_incubator_codec_ohttp_hpke_boringssl_HKDF_expand(JNIEnv* env, jclass clazz, jlong digest, jint out_len, jbyteArray prk_array, jbyteArray info_array) {
    native_bytes prk;
    native_bytes info;
    native_bytes out;
    jbyteArray result = NULL;

    native_bytes_init(&prk);
    native_bytes_init(&info);
    native_bytes_init(&out);

    if (out_len < 0 ||
            !native_bytes_load(env, prk_array, &prk) ||
            !native_bytes_load(env, info_array, &info) ||
            !native_bytes_alloc(&out, (size_t) out_len)) {
        goto cleanup;
    }
    int res = HKDF_expand(out.data, out.len, (const EVP_MD *) digest, prk.data, prk.len, info.data, info.len);
    clear_error_if_failed(res);
    result = to_byte_array(env, res, out.data, out.len);

cleanup:
    native_bytes_cleanse_and_free(&prk);
    native_bytes_free(&info);
    native_bytes_cleanse_and_free(&out);
    return result;
}
// JNI Registered Methods End

// JNI Method Registration Table Begin
static const JNINativeMethod statically_referenced_fixed_method_table[] = {
  { "EVP_hpke_x25519_hkdf_sha256", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_x25519_hkdf_sha256 },
  { "EVP_hpke_xwing", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_xwing },
  { "EVP_hpke_mlkem768", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_mlkem768 },
  { "EVP_hpke_mlkem1024", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_mlkem1024 },

  { "EVP_hpke_hkdf_sha256", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_hkdf_sha256 },
  { "EVP_hpke_aes_128_gcm", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_aes_128_gcm },
  { "EVP_hpke_aes_256_gcm", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_aes_256_gcm },
  { "EVP_hpke_chacha20_poly1305", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_hpke_chacha20_poly1305 },

  { "EVP_aead_aes_128_gcm", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_aead_aes_128_gcm },
  { "EVP_aead_aes_256_gcm", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_aead_aes_256_gcm },
  { "EVP_aead_chacha20_poly1305", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_aead_chacha20_poly1305 },
  { "EVP_AEAD_DEFAULT_TAG_LENGTH", "()I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_DEFAULT_TAG_LENGTH }
};

static const jint statically_referenced_fixed_method_table_size = sizeof(statically_referenced_fixed_method_table) / sizeof(statically_referenced_fixed_method_table[0]);
static const JNINativeMethod fixed_method_table[] = {
  { "EVP_HPKE_CTX_new", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_new },
  { "EVP_HPKE_CTX_cleanup", "(J)V", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_cleanup },
  { "EVP_HPKE_CTX_free", "(J)V", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_free },
  { "EVP_HPKE_CTX_setup_sender", "(JJJJ[B[B)[B", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_setup_sender },
  { "EVP_HPKE_CTX_setup_sender_with_seed_for_testing", "(JJJJ[B[B[B)[B", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_setup_sender_with_seed_for_testing },
  { "EVP_HPKE_CTX_setup_recipient", "(JJJJ[B[B)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_setup_recipient },
  { "EVP_HPKE_CTX_open", "(JJIJIJI)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_open },
  { "EVP_HPKE_CTX_seal", "(JJIJIJI)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_seal },
  { "EVP_HPKE_CTX_export", "(JI[B)[B", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_export },
  { "EVP_HPKE_CTX_kdf", "(J)J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_kdf },
  { "EVP_HPKE_CTX_max_overhead", "(J)I", (void * ) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_CTX_max_overhead },
  { "EVP_HPKE_KEY_new", "()J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_new },
  { "EVP_HPKE_KEY_cleanup", "(J)V", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_cleanup },
  { "EVP_HPKE_KEY_free", "(J)V", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_free },
  { "EVP_HPKE_KEY_generate", "(JJ)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_generate },
  { "EVP_HPKE_KEY_init", "(JJ[B)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_init },
  { "EVP_HPKE_KEY_public_key", "(J)[B", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_public_key },
  { "EVP_HPKE_KEY_private_key", "(J)[B", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEY_private_key },
  { "EVP_HPKE_KEM_public_key_len", "(J)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KEM_public_key_len },
  { "memory_address", "(Ljava/nio/ByteBuffer;)J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_memory_address },

  { "EVP_AEAD_key_length", "(J)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_key_length },
  { "EVP_AEAD_nonce_length", "(J)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_nonce_length },
  { "EVP_AEAD_max_overhead", "(J)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_max_overhead },

  { "EVP_AEAD_CTX_new", "(J[BI)J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_new },
  { "EVP_AEAD_CTX_cleanup", "(J)V", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_cleanup },
  { "EVP_AEAD_CTX_free", "(J)V", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_free },
  { "EVP_AEAD_CTX_seal", "(JJIJIJIJI)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_seal },
  { "EVP_AEAD_CTX_open", "(JJIJIJIJI)I", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_AEAD_CTX_open },

  { "EVP_HPKE_KDF_hkdf_md", "(J)J", (void *) netty_incubator_codec_ohttp_hpke_boringssl_EVP_HPKE_KDF_hkdf_md },
  { "HKDF_extract", "(J[B[B)[B", (void *) netty_incubator_codec_ohttp_hpke_boringssl_HKDF_extract },
  { "HKDF_expand", "(JI[B[B)[B", (void *) netty_incubator_codec_ohttp_hpke_boringssl_HKDF_expand }
};

static const jint fixed_method_table_size = sizeof(fixed_method_table) / sizeof(fixed_method_table[0]);

// JNI Method Registration Table End

// IMPORTANT: If you add any NETTY_JNI_UTIL_LOAD_CLASS or NETTY_JNI_UTIL_FIND_CLASS calls you also need to update
//            BoringSSL to reflect that.
static jint netty_incubator_codec_ohttp_hpke_boringssl_JNI_OnLoad(JNIEnv* env, char const* packagePrefix) {
    int ret = JNI_ERR;
    int staticallyRegistered = 0;
    int nativeRegistered = 0;

    // We must register the statically referenced methods first!
    if (netty_jni_util_register_natives(env,
            packagePrefix,
            STATICALLY_CLASSNAME,
            statically_referenced_fixed_method_table,
            statically_referenced_fixed_method_table_size) != 0) {
        goto done;
    }
    staticallyRegistered = 1;

    if (netty_jni_util_register_natives(env,
            packagePrefix,
            BORINGSSL_CLASSNAME,
            fixed_method_table,
            fixed_method_table_size) != 0) {
        goto done;
    }
    nativeRegistered = 1;

    // Initialize this module

    staticPackagePrefix = packagePrefix;

    ret = NETTY_JNI_UTIL_JNI_VERSION;
done:
    if (ret == JNI_ERR) {
        if (staticallyRegistered == 1) {
            netty_jni_util_unregister_natives(env, packagePrefix, STATICALLY_CLASSNAME);
        }
        if (nativeRegistered == 1) {
            netty_jni_util_unregister_natives(env, packagePrefix, BORINGSSL_CLASSNAME);
        }
        // We did not take ownership of the packagePrefix (see staticPackagePrefix) so we need to free it.
        // This is a no-op for static builds as the packagePrefix is NULL in this case.
        free((void*) packagePrefix);
    }
    return ret;
}

static void netty_incubator_codec_ohttp_hpke_boringssl_JNI_OnUnload(JNIEnv* env) {
    netty_jni_util_unregister_natives(env, staticPackagePrefix, STATICALLY_CLASSNAME);
    netty_jni_util_unregister_natives(env, staticPackagePrefix, BORINGSSL_CLASSNAME);
    free((void*) staticPackagePrefix);
    staticPackagePrefix = NULL;
}

// Invoked by the JVM when statically linked

// We build with -fvisibility=hidden so ensure we mark everything that needs to be visible with JNIEXPORT
// https://mail.openjdk.java.net/pipermail/core-libs-dev/2013-February/014549.html

// Invoked by the JVM when statically linked
JNIEXPORT jint JNI_OnLoad_netty_incubator_codec_ohttp_hpke_boringssl(JavaVM* vm, void* reserved) {
    return netty_jni_util_JNI_OnLoad(vm, reserved, LIBRARYNAME, netty_incubator_codec_ohttp_hpke_boringssl_JNI_OnLoad);
}

// Invoked by the JVM when statically linked
JNIEXPORT void JNI_OnUnload_netty_incubator_codec_ohttp_hpke_boringssl(JavaVM* vm, void* reserved) {
    netty_jni_util_JNI_OnUnload(vm, reserved, netty_incubator_codec_ohttp_hpke_boringssl_JNI_OnUnload);
}

#ifndef NETTY_OHTTP_HPKE_BORINGSSL_BUILD_STATIC
JNIEXPORT jint JNI_OnLoad(JavaVM* vm, void* reserved) {
    return netty_jni_util_JNI_OnLoad(vm, reserved, LIBRARYNAME, netty_incubator_codec_ohttp_hpke_boringssl_JNI_OnLoad);
}

JNIEXPORT void JNI_OnUnload(JavaVM* vm, void* reserved) {
    netty_jni_util_JNI_OnUnload(vm, reserved, netty_incubator_codec_ohttp_hpke_boringssl_JNI_OnUnload);
}
#endif /* NETTY_OHTTP_HPKE_BORINGSSL_BUILD_STATIC */
