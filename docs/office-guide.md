# Office Tool guide

`htk-office` runs on one office PC that is never connected to the Internet. It asks for the
master passphrase each time. Its files are in `HTK Office` in your user folder; use `--home`
for another place.

## Once

```
htk-office init-master
```

Choose a long passphrase and store it apart from the PC. Print the fingerprint for the office
file. Give the `HTK_MASTER_PUBKEY` line to whoever builds the lab programs; it is not secret.

Copy `master.key` and `register.htkdb` to two encrypted USB drives now, and again every month
and after issuing licences. If both are lost, no licence can be renewed.

## Each year: encrypt the templates

```
htk-office pack create --name CBSE-C6-2026 --src "D:\Templates\Class 6"
```

The encrypted files go to `HTK Office\packs\CBSE-C6-2026`. After changing a template, run it
again with `--update` and a new `--out` folder; existing licences open the new files.

## A new school

```
htk-office school add --id TN-CBE-0042 --name "Sri Example School, Coimbatore"
htk-office licence issue --school TN-CBE-0042 --requests E:\requests --packs CBSE-C6-2026 --months 11
```

Every request file is called `request.htkr`, so keep each PC's file in its own subfolder.
Copy the resulting `licence.htkl` to every PC.

| Later | Command |
|---|---|
| Add a PC | `licence addpc --school … --requests <folder with only the new PC>` |
| Replace a PC, same name | the same, with `--replace` |
| Renew | `renew --school … --months 11` |
| Renew for a new school year | `renew --school … --new-school-key` (send the file, not only the code) |
| Clear a clock lock | `unlock --school … --pc PC-07 --reason clock` |
| Allow pen drives | `usb-unlock --school … --pc PC-07 --minutes 30` |
| Trace a leaked file | `inspect <file> --verify` |
| Check a school's logs | `audit <folder>` |

Without `--verify`, `inspect` shows what the file claims, which someone could have edited.
Use `--verify` before relying on it as evidence.

`HTK_OFFICE_PASSPHRASE` is for automated tests. Do not set it on the office PC.
