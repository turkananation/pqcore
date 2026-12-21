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
