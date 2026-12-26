# ThermalCtl

Three-button controller for `/var/db/com.apple.xpc.launchd/disabled.plist`
on **iPhone15,2 / iOS 27.0.1 (24A446)**.

The kernel read/write primitive is Terminus (Apple Neural Engine carrier,
`sources/krw` + `sources/kaslr`, see upstream Revealer-team/Terminus).

## Buttons

| Button | What it does |
|---|---|
| 检查当前状态 | Says whether the plist is in the initial (byte-identical to the bundled original) or modified state, and whether file ownership/permissions are normal (expects 501:501 0755). |
| 禁用启动 | Prints the state first. If not yet disabled, inserts `<key>com.apple.thermalmonitord</key><true/>` in front of the final `</dict>`, backs up the original to `Documents/disabled.plist.orig`, writes, re-reads and verifies. |
| 恢复原始 plist | Prints the state first. If changed, writes back the bundled factory bytes (embedded from this device), verifies byte equality. |

`Documents/disabled.plist.before` keeps the bytes as they were just before the
last write; `Documents/disabled.plist.after` is the file as read back after
the write, for diffing.

Take effect after reboot. The bundled original (`src/original_plist.h`) is a
verbatim capture of this device's `disabled.plist` (475 bytes, 6 entries).

## Permissions

The stock file is root:wheel 0644.  After every write the app runs fchmod 0644
and chowns it back to 0:0 through the in-memory apfs_fsnode (Terminus krw),
so the on-disk state is 0:0 0644 again.  Since a 0:0 0644 file is no longer
writable by uid 501, the next write borrows uid 501 in the fsnode for the
open() call only and puts 0:0 back before any byte is written.

Status view expects `uid=0 gid=0 mode=644` and shows the file flags
(`0x0` = no uchg/schg lock), the parsed plist state and whether
thermalmonitord is running.
