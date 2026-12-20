// First-party Android AArch64 JNI sample. No headers, imports or JNIEnv callbacks.
// static native int nativeAnswer(int value) in com.example.nativefixture.Smoke.
.text
.p2align 2
.global Java_com_example_nativefixture_Smoke_nativeAnswer
.type Java_com_example_nativefixture_Smoke_nativeAnswer, %function
Java_com_example_nativefixture_Smoke_nativeAnswer:
    add w0, w2, #5
    ret
.size Java_com_example_nativefixture_Smoke_nativeAnswer, .-Java_com_example_nativefixture_Smoke_nativeAnswer
.section .note.GNU-stack,"",%progbits
