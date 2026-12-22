#include <jni.h>

#if !defined(__aarch64__)
#error Garden Tally fixture is built for ARM64.
#endif

extern "C" JNIEXPORT jlong JNICALL
Java_org_a64runtime_gardentally_HarvestActivity_estimate(
        JNIEnv*, jclass, jint beans, jint peas) {
    return 4LL * beans + 7LL * peas + static_cast<jlong>(beans) * peas;
}
