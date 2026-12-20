# TextView APK

First-party, deterministic, **unsigned** no-Google test fixture. It contains only
binary AndroidManifest.xml and DEX 035 in uncompressed ZIP entries. The package
com.example.textview exposes .MainActivity through a MAIN/LAUNCHER filter;
minimum SDK 21, target SDK 28. No resources, assets, native .so files, network
access, permissions, or system image.

The activity constructor calls Activity.<init>(); its protected onCreate(Bundle)
calls the framework superclass. It then instantiates android.widget.TextView
with this Activity as Context, loads the constant "Hello from APK", calls
TextView.setText(CharSequence), and passes the same view to
Activity.setContentView(View). Four 32-bit registers: v0 is view, v1 string,
v2 this and v3 the incoming Bundle. See verify.py for exact decoded operations.

From this folder, run python build_fixture.py followed by python verify.py.
Optional python verify.py --androguard independently decodes the archive, binary
manifest, class, method signatures, register operands and instruction stream via
Androguard 3.3.5. SHA-256 of textview.apk:
b2ca9eb1d940affa3c8986c191e3ab058f766650c80584c1a5266d3481548636

This fixture was verified by a package/bytecode decoder, **not installed** on
Android. Static validation is not proof of executing the activity, rendering a
screen, Android-wide compatibility, or ARM native binary translation.