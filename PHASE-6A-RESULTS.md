# Phase 6A: authenticate an owned APK v2 split set

Windows 357/357 release and strict library Clippy passed. APK signature cryptography uses Windows CNG; bounded profile only: v2, one signer, one cert, RSA-2048 PKCS#1 SHA-256 0x0103, no chain trust.
- Three owned APKs were signed with official Google apksig 8.3.2. Valid A base + A split verifies, matching cert fingerprint independently. Same manifest signed B is rejected from A set even though B independently verifies. Unsigned/corrupted controls reject.
- Hash all three APK content sections using AOSP v2 chunk format and normalized EOCD. Consume the same authenticated local entry/header bounds and exact selected ZIP directory/EOCD before reading any manifest.
- apk-splits is still metadata only; use explicit apk-splits-verified to check integrity and one common signer. Narrow signer verification is not package completeness, publisher trust, installation or Android launch.
- Next: authenticate a code-bearing base/split pair and then run a bounded DEX call across the physical APK boundary. No Roblox APK run.
