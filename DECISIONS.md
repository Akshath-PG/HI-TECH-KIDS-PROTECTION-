# Decisions

Choices made while building, where the specification is silent, inconsistent or needed a change.

Open security questions and known limits are kept out of this file while the repository is
public. They go to HiTech Kids directly.

## Differences from the specification

1. **Wrapped key is 72 bytes, not 48** (6.2). The stored nonce (24), key (32) and tag (16)
   add up to 72.
2. **Typed codes carry a 55-bit MAC, not 60** (7.4). The listed fields need 128 bits plus a
   type (renew, unlock, USB), but 25 characters hold 125. Guessing still takes about 2^54 tries.
3. **Keys are sealed to a public key** (6.3). The office cannot derive a key from a secret
   that never leaves the PC. The PC secret is therefore an X25519 private key; the request
   file carries only the public half. Each licence entry is sealed with
   X25519 + HKDF-SHA256 + XChaCha20-Poly1305 and also bound to the fingerprint.
4. **The fingerprint is four hashes, not one** (7.2). A single hash cannot match 3 of 4.
   The sealed key is wrapped once per accepted combination (see 29).
5. **Programs cannot use libhtk directly in the lab.** Only SYSTEM can read the PC secret and
   state, and programs run as the student. They must go through Guard's pipe. The `open(path)`
   and `save(path)` functions in 9.2 are the pipe client in `crates/htk-client`.

## Format and keys

6. Flag bit 2 marks chunked content. Content over 8 MiB is chunked; streaming always is.
   Chunks use the STREAM construction with a 19-byte prefix; the rest of the nonce field is zero.
7. The "pack id" field holds a 16-byte hash of the pack name, or of school id and year.
8. Changing the key id in a file read through a vault gives `HTK_E_KEY`, not
    `HTK_E_INTEGRITY`: the key lookup fails before anything can be authenticated.
9. Extra error codes: `HTK_E_CODE`, `HTK_E_OUTDATED`, `HTK_E_PROGRAM`, `HTK_E_INPUT`,
    `HTK_E_IO`, `HTK_E_INTERNAL`.
10. A signature covers a type name as well as the payload, so a licence cannot be passed off
    as a renewal or a manifest.

## Licensing

11. Renewal codes work once on each PC of the school. Unlock and USB codes are for one PC and
    must be used within 7 days of issue; they are refused, not used up, while the PC date is wrong.
12. A renewal code is good through the end of its day (UTC). It cannot shorten a licence.
13. USB codes hold the minutes in 5-minute steps, from 5 to 160.
14. A licence can be imported up to one day before its start date, for slightly wrong clocks.
15. Importing the original licence again does not undo a renewal. An older licence, or one from
    another school, is refused.
16. An add-on licence (M2) must reuse the original licence id and code key, so that one
    renewal code works for the whole school.
17. Revocation (7.4) is mentioned but not described, so it is not built.

## Tools

18. `windows-sys` instead of `windows` (smaller, same API), and the motherboard serial comes
    from the firmware table instead of WMI (no COM).
19. The Python binding uses `ctypes`, so it does not depend on Thonny's Python version.
20. No networking crates are allowed. `ci/check-no-network.sh` has no exceptions.

## Office Tool

21. The register is a SQLite database held in memory and encrypted as a whole file with
    XChaCha20-Poly1305. SQLCipher would add OpenSSL.
22. The passphrase protects `master.key`, which holds the signing key and the register's key.
    Argon2id uses 128 MiB and 3 passes.
23. A renewal adds to the time left, or counts from today if the licence has ended. The end is
    rounded up to midnight UTC so the renewal file and the typed code give the same date.
24. One typed renewal code serves the whole school. It cannot carry keys, so a new school key or
    new packs need the renewal file.
25. School years run April to March unless `--year` says otherwise.
26. Two requests with the same PC secret are refused, because one PC was copied from the other.
    Matching hardware values alone give a warning.
27. Added options: `pack create --update` and `--out`, `licence issue --until`, `--year`,
    `--grace-days`, `--programs`, `--print`, `--usb`, `--max-pcs`, `licence addpc --replace`, and
    `inspect --verify`.
28. Event logs are JSON lines in `.htklog` files. Each entry is signed with a key derived from
    the PC secret and holds the hash of the entry before it. The activation request carries the
    public half of that key. Guard (M3) writes this format.

## Guard

Decided by HiTech Kids before M3; these change the specification:

29. **The motherboard must always match** (7.2), plus two of the other three values. If a PC
    reports no usable motherboard serial, the other three must all match, and the Office Tool
    says so when the licence is issued.
30. **The clock lock ends by itself** once the date is right (7.5). An unlock code is needed only
    when the date had once been too far ahead.
31. **Renewal details need a teacher PIN** (7.4), chosen at installation. Everyone sees only a
    plain mark on the tray icon. Five wrong PINs mean a 5-minute wait, also after a restart. A
    forgotten PIN needs a code from HiTech Kids (`pin-reset`, the fourth kind of typed code).
32. **Pen drives always need a USB code**, also for importing a file. Drives that are plugged in
    when the time ends are disconnected.
33. **Administrators can delete** in `Sample Template Files` and `Saved Files` (8.2 gave them read
    access). Students can create and change files in `Saved Files` but not delete or rename.
    Nothing outside the `HiTech Kids` folder is changed, and Guard refuses to protect a folder
    with another name.
34. Guard keeps the last 5 versions of every file saved through it. An administrator lists
    and restores them with `htk-guard versions` and `htk-guard restore`.

Chosen while building:

35. Added pipe requests: `save` (encrypts, keeps a version and writes the file), `teacher`,
    `set_pin`, `activation_request`, `export_log`, `versions` and `restore`. Messages are a JSON
    header followed by raw bytes, because files can be large. One file can be up to 256 MiB.
36. Guard writes to `Saved Files` with the rights of the program that asked, never its own.
37. A protected program is recognised by its hash in `programs.htkm`, signed with
    `htk-office programs`, and by running from Guard's own folder.
38. Guard keeps two copies of its records and uses the newer one.
39. Running time counts towards the licence as well as the date. Dates of saved files and
    earlier Windows start times are only logged as signs of a changed clock, because they can
    be wrong for harmless reasons.
40. A PC without a licence has no USB block, so that the first licence can be brought on a pen drive.
41. Blocking covers the newer USB disk driver (`UASPStor`) as well as `USBSTOR`. The earlier
    settings return on uninstall.
42. Temporary files are cleaned every 30 minutes if older than 15, and all of them at logon. Each
    user's folder is cleaned with that user's rights.
43. The tray app starts from the `Run` key at logon, not from the service. The icon is a small
    process of its own; the window is a second one that ends when closed.
44. Teacher details hide after a minute, and messages that students may see give no dates.
45. `.htk\recovery` comes with the first program that needs it (M4).
46. Test builds take their public key from the registry. Release builds ignore that setting.
47. Windows programs include the Visual C++ runtime, because lab PCs may not have it.
