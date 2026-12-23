#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "pqcore.h"

/* Thin JNI shim over the C ABI. It caches no JNIEnv: every call receives one
 * from the JVM, and the PQCore C ABI is serialized internally. */

static void throw_pqcore(JNIEnv *env, pqcore_error_t error) {
    char message[96];
    jclass cls;
    if (error.code == PQCORE_OK) {
        return;
    }
    cls = (*env)->FindClass(env, "java/lang/IllegalStateException");
    if (cls == NULL) {
        return;
    }
    (void)snprintf(message, sizeof message, "PQCore error %d (detail 0x%08x)",
                   (int)error.code, (unsigned)error.detail);
    (*env)->ThrowNew(env, cls, message);
}

JNIEXPORT jlong JNICALL
Java_com_pqcore_Pqcore_create(JNIEnv *env, jobject self) {
    pqcore_module_t handle = 0;
    pqcore_error_t error;
    (void)self;
    error = pqcore_module_create(&handle);
    if (error.code != PQCORE_OK) {
        throw_pqcore(env, error);
        return 0;
    }
    return (jlong)handle;
}

JNIEXPORT void JNICALL
Java_com_pqcore_Pqcore_destroy(JNIEnv *env, jobject self, jlong handle) {
    pqcore_error_t error;
    (void)self;
    error = pqcore_module_destroy((pqcore_module_t)handle);
    throw_pqcore(env, error);
}

JNIEXPORT jbyteArray JNICALL
Java_com_pqcore_Pqcore_sha256(JNIEnv *env, jobject self, jlong handle,
                             jbyteArray input) {
    jsize length;
    jbyte *bytes;
    jbyteArray output = NULL;
    uint8_t digest[32] = {0};
    pqcore_service_output_t service = {0};
    pqcore_error_t error;
    (void)self;

    if (input == NULL) {
        jclass cls = (*env)->FindClass(env, "java/lang/NullPointerException");
        if (cls != NULL) {
            (*env)->ThrowNew(env, cls, "input must not be null");
        }
        return NULL;
    }
    length = (*env)->GetArrayLength(env, input);
    bytes = (*env)->GetByteArrayElements(env, input, NULL);
    if (bytes == NULL) {
        return NULL;
    }
    error = pqcore_module_sha256((pqcore_module_t)handle,
                                 (const uint8_t *)bytes, (uint32_t)length,
                                 digest, &service);
    (*env)->ReleaseByteArrayElements(env, input, bytes, JNI_ABORT);
    if (error.code != PQCORE_OK) {
        throw_pqcore(env, error);
        return NULL;
    }
    output = (*env)->NewByteArray(env, (jsize)sizeof digest);
    if (output != NULL) {
        (*env)->SetByteArrayRegion(env, output, 0, (jsize)sizeof digest,
                                   (const jbyte *)digest);
    }
    return output;
}

JNIEXPORT void JNICALL
Java_com_pqcore_Pqcore_integrityCheck(JNIEnv *env, jobject self, jlong handle,
                                      jbyteArray image, jbyteArray expected) {
    jsize image_len;
    jsize expected_len;
    jbyte *image_bytes = NULL;
    jbyte *expected_bytes = NULL;
    pqcore_error_t error;
    (void)self;

    if (image == NULL || expected == NULL) {
        jclass cls = (*env)->FindClass(env, "java/lang/NullPointerException");
        if (cls != NULL) {
            (*env)->ThrowNew(env, cls, "image and expected digest must not be null");
        }
        return;
    }
    expected_len = (*env)->GetArrayLength(env, expected);
    if (expected_len != 32) {
        jclass cls = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
        if (cls != NULL) {
            (*env)->ThrowNew(env, cls, "expected digest must be 32 bytes");
        }
        return;
    }
    image_len = (*env)->GetArrayLength(env, image);
    image_bytes = (*env)->GetByteArrayElements(env, image, NULL);
    expected_bytes = (*env)->GetByteArrayElements(env, expected, NULL);
    if (image_bytes == NULL || expected_bytes == NULL) {
        if (image_bytes != NULL) {
            (*env)->ReleaseByteArrayElements(env, image, image_bytes, JNI_ABORT);
        }
        if (expected_bytes != NULL) {
            (*env)->ReleaseByteArrayElements(env, expected, expected_bytes, JNI_ABORT);
        }
        return;
    }
    error = pqcore_module_integrity_check((pqcore_module_t)handle,
                                          (const uint8_t *)image_bytes,
                                          (uint32_t)image_len,
                                          (const uint8_t *)expected_bytes);
    (*env)->ReleaseByteArrayElements(env, image, image_bytes, JNI_ABORT);
    (*env)->ReleaseByteArrayElements(env, expected, expected_bytes, JNI_ABORT);
    throw_pqcore(env, error);
}

JNIEXPORT void JNICALL
Java_com_pqcore_Pqcore_selfTest(JNIEnv *env, jobject self, jlong handle) {
    pqcore_error_t error;
    (void)self;
    error = pqcore_module_self_test((pqcore_module_t)handle);
    throw_pqcore(env, error);
}

JNIEXPORT void JNICALL
Java_com_pqcore_Pqcore_instantiateDrbg(JNIEnv *env, jobject self, jlong handle,
                                       jbyteArray seed) {
    jsize length;
    jbyte *bytes;
    pqcore_error_t error;
    (void)self;

    if (seed == NULL) {
        jclass cls = (*env)->FindClass(env, "java/lang/NullPointerException");
        if (cls != NULL) {
            (*env)->ThrowNew(env, cls, "seed material must not be null");
        }
        return;
    }
    length = (*env)->GetArrayLength(env, seed);
    bytes = (*env)->GetByteArrayElements(env, seed, NULL);
    if (bytes == NULL) {
        return;
    }
    error = pqcore_module_instantiate_drbg((pqcore_module_t)handle,
                                          (const uint8_t *)bytes,
                                          (uint32_t)length);
    (*env)->ReleaseByteArrayElements(env, seed, bytes, JNI_ABORT);
    throw_pqcore(env, error);
}

JNIEXPORT void JNICALL
Java_com_pqcore_Pqcore_reseed(JNIEnv *env, jobject self, jlong handle,
                              jbyteArray seed) {
    jsize length;
    jbyte *bytes;
    pqcore_service_output_t service = {0};
    pqcore_error_t error;
    (void)self;

    if (seed == NULL) {
        jclass cls = (*env)->FindClass(env, "java/lang/NullPointerException");
        if (cls != NULL) {
            (*env)->ThrowNew(env, cls, "seed material must not be null");
        }
        return;
    }
    length = (*env)->GetArrayLength(env, seed);
    bytes = (*env)->GetByteArrayElements(env, seed, NULL);
    if (bytes == NULL) {
        return;
    }
    error = pqcore_module_reseed((pqcore_module_t)handle,
                                 (const uint8_t *)bytes, (uint32_t)length,
                                 &service);
    (*env)->ReleaseByteArrayElements(env, seed, bytes, JNI_ABORT);
    throw_pqcore(env, error);
}

JNIEXPORT void JNICALL
Java_com_pqcore_Pqcore_finalizeModule(JNIEnv *env, jobject self, jlong handle) {
    pqcore_error_t error;
    (void)self;
    error = pqcore_module_finalize((pqcore_module_t)handle);
    throw_pqcore(env, error);
}
