# Testing Guard on a Windows 11 PC

Takes about 30 minutes. Use a PC without important work on it. The kit makes its own
throwaway key, so nothing here touches real licences.

## Set up

1. On GitHub, open the latest **CI** run of the pull request and download **guard-test-kit**.
   Unzip it to `C:\kit`.
2. Right-click the Start button, choose **Terminal (Admin)**, and run:

   ```
   cd C:\kit
   Get-ChildItem | Unblock-File
   powershell -ExecutionPolicy Bypass -File setup.ps1
   ```

3. Write down the student password it shows. Restart the PC.

Below, "as admin" means in a Terminal (Admin) window, in `C:\kit`.

## Check

Tick each line, or write down what you saw instead.

**Student.** Sign in as **HTK Student**.

- [ ] A round blue **H** with an orange dot is near the clock (perhaps behind the **^**).
- [ ] Double-click **HTK open** on the desktop: the test letter shows.
- [ ] Double-click **HTK save**, type a line. **HTK open** then shows that line too.
- [ ] In `C:\HiTech Kids\Saved Files\WordCraft`: the file opens as unreadable text in Notepad,
      and Windows asks for an administrator when you try to delete or rename it.
- [ ] The same is true for `Sample Template Files\WordCraft\Letter.txt.htk`.
- [ ] Creating and deleting a file in Documents and on the desktop works as always.
- [ ] Click the **H**. The window says **Ready** and shows no date.
- [ ] PIN `1111` is refused. PIN `2468` shows the licence end date.
- [ ] Five wrong PINs in a row: even the right PIN has to wait 5 minutes.

**Pen drive.**

- [ ] Plug in a pen drive: it does not appear. Keyboard and mouse still work.
- [ ] As admin, run `powershell -ExecutionPolicy Bypass -File code.ps1 usb`. Type the code in the
      H window. Unplug the pen drive and plug it in again: it opens.
- [ ] After 5 minutes the pen drive disappears by itself. Close its windows first.

**Restart.**

- [ ] Restart with the pen drive plugged in: it stays blocked, and **HTK open** still works.

**Date.** Turn off "Set time automatically" in Windows settings first.

- [ ] Set the date back by 2 days: within 10 seconds the H window opens and says the date looks wrong.
      **HTK open** is refused.
- [ ] Set the right date again: files open without a code.
- [ ] Set the date 2 months ahead: the window says the licence has ended.
- [ ] As admin, run `code.ps1 renew` as above and type the code: files open.
- [ ] Set the right date again. Because the PC has seen a later date, it stays locked.
      `code.ps1 clock` prints the code that unlocks it.
- [ ] Turn "Set time automatically" on again.

**Forgotten PIN.**

- [ ] `code.ps1 pin` prints a code. The window then asks for a new PIN, and only the new one works.

**Deleting as an administrator.**

- [ ] Signed in with your own administrator account, delete `My work.txt.htk`: Windows asks for
      permission, then deletes it.
- [ ] As admin, this brings it back:

  ```
  & "C:\Program Files\HiTech Kids\htk-guard.exe" versions "WordCraft/My work.txt.htk"
  & "C:\Program Files\HiTech Kids\htk-guard.exe" restore "WordCraft/My work.txt.htk" --version 1
  ```

## Remove everything

As admin: `powershell -ExecutionPolicy Bypass -File remove.ps1`

- [ ] It says **Everything is removed**, and pen drives work again.
