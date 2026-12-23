# Keeping libhtk separate from GPL code

libhtk is proprietary. HiTech Blocks (the TurboWarp Desktop fork) is GPL-3.0, so it must
never link, load or bundle-link libhtk. That includes the Node binding in `bindings/node`.

HiTech Blocks talks to libhtk only across a process boundary: it starts `htk-helper.exe`
and exchanges JSON over stdin/stdout, or uses the Guard named pipe. Offer the complete
source of the fork to every school that receives it.

The Node binding exists because the specification lists it. It is for our own tools and
tests. Thonny is MIT-licensed, so it may load libhtk, but in the lab it also has to go
through Guard, because only Guard can read the PC's secret.
