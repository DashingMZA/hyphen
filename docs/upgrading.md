# Upgrading from 0.1.x

Hyphen 0.2.0 uses a new group format and cannot talk to 0.1.0 or 0.1.1: a 0.1.x machine can neither connect to a 0.2.0 machine nor pair with it, and the two versions do not appear in each other's list of detected machines. When a pairing is attempted between the two (by typing the other machine's address), the 0.2.0 machine tells you that the other machine still runs 0.1.x (the 0.1.x machine only reports a failed pairing).

After the update, each machine leaves its old group: the old group file is kept aside in the data folder (`membership-0.1.pb.old`, never read again) and a notification and a banner say so. The list of machines with sharing switched off belonged to the old group and is cleared. To share the clipboard again:

1. update Hyphen on every machine of the group (installed copies with automatic updates on are offered the update; it installs only when you click the update item in the icon menu, which version 0.1.x, in French only, labels **Installer la mise à jour 0.2.0** ("Install update 0.2.0"));
2. on one of them, create a new group by adding a machine (**Add a machine**, then **Show a code**; or `add`);
3. on each of the others, join it (**Join a group**, or `join`).

Machine identities are kept: there is no need to reset them. The set-aside file is deleted once the machine belongs to a new group.

Before starting 0.2.0, quit any 0.1.x `hyphen.exe` or portable copy that uses the same data folder: the old and new versions do not see each other's "already running" lock, and the two would then run at the same time.
