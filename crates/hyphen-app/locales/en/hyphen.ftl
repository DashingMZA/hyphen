# Hyphen: user-facing texts, in Fluent (https://projectfluent.org).
# This English file is the reference: every other language has the same keys, and
# uses only the variables used here. CONTRIBUTING.md explains how to add a language.
#
# For translators:
# - Keep each message on one line: a line break would be shown to the user.
# - Do not translate: Hyphen, config.toml, group.pb, Deskflow, KeePass.exe, Intune / GPO.
# - A text that quotes a button or a menu item must quote it exactly as translated below.
# - { $name }, { $signer }, { $subject }, { $waiting }, { $authors }, { $machine },
#   { $introducer } and { $via } are machine names (or comma-separated lists of names).
# - Messages starting with "ui-" are shown by the settings window: they may use plain
#   variables only (no selectors).

# The name of this language, in this language (shown in the language list).
language-name = English

-new-code = On the other machine, open "Add a machine" and click "Show a code" to get a new code.
-sharing-stays-paused = Sharing stays paused while it is pending.

## Tray icon

tray-add = Add a machine…
tray-join = Join a group…
tray-settings = Settings…
tray-machines = Connected machines
tray-quit = Quit
tray-pause = Pause
tray-resume = Resume
tray-no-other-machine = No other machine
tray-machine-connected = { $name } — connected
tray-machine-disconnected = { $name } — not connected
# A menu item; $version is the version number of the update.
tray-install-update = Install update { $version }
tray-tooltip-active = { $count ->
    [one] Hyphen — active ({ $count } machine connected)
   *[other] Hyphen — active ({ $count } machines connected)
}
tray-tooltip-paused = Hyphen — paused
tray-tooltip-none = Hyphen — no machine connected
# Shown for a machine whose name is empty; $id is a short identifier.
machine-fallback-name = Machine { $id }

## Settings window: error texts

rename-pending = Restart Hyphen to apply the new name before pairing.
restarting = Hyphen is restarting…
unknown-machine = Unknown machine.
config-unreadable = Settings not saved: config.toml is unreadable. Fix or delete it, then try again.
config-paused = Unreadable settings: sharing is paused. Fix or delete config.toml, then resume.
config-still-paused = config.toml is still unreadable: sharing stays paused. Fix or delete it, then resume.
# $cause is a complete sentence.
settings-not-saved = Settings not saved. { $cause }
rename-in-group = Leave the group to rename this machine.
restart-for-port = The port will be used after Hyphen restarts (automatic).
restart-for-name = The new name will be used after Hyphen restarts (automatic).
bad-address = Invalid address: enter for example 192.168.1.5 or office-pc:47600.
unknown-host = Address not found: check the name of the other machine or enter its IP address.
nearby-gone = This machine is no longer visible on the network: choose it again or enter its address.
bad-request = Invalid request: reopen the window and try again.
autostart-not-changed = Automatic startup not changed.
bad-name = Invalid name: 1 to 64 characters, no control character.
bad-port = Invalid port (1 to 65535).
bad-cap = Maximum size: 1 to 50 MiB.
bad-zoom = Zoom: 50 to 200 %.
bad-expiry = Expiry delay: 10 to 600 seconds.
too-many-apps = Exclusions: 100 programs at most.
bad-excluded-app = Exclusion no. { $number }: a program name is expected, for example KeePass.exe.
bad-file-transfer = Unknown transfer mode.
bad-language = Unknown language.

## Break with Hyphen 0.1

old-group-notice = Hyphen 0.2.0 uses a new group format, incompatible with versions 0.1. Your old group is no longer used on this machine. Update Hyphen on all your machines, then create a new group on one of them and add the others to it (Add a machine).
outdated-pairing-attempt = A machine running an earlier version of Hyphen (0.1) tried to join the group. Update it to 0.2.0, then pair again.
outdated-peer = The other machine runs an earlier version of Hyphen (0.1). Update it to 0.2.0, then pair again.

## States of the group

revoked = This machine was revoked from this group and cannot come back with its current identity. To add it again, create a new identity (Machines page), then pair it again.
group-full = The group is full (10 machines at most).
log-full = The group log is full: no machine can be added or removed any more. Create a new group on one machine and add the others to it.
removed-elsewhere-unnamed = For the other machines of the group, this machine has been removed; that removal is waiting for your approval here. Until then, this machine can neither add nor remove machines.
group-saturated = The group log is full (far too many additions and removals, perhaps caused by a malicious machine). For safety, Hyphen shares nothing with this group any more. Leave the group on every machine, then create a new one and add your machines to it.
group-overfull = The group has more than 16 machines (simultaneous additions, or a malicious machine). For safety, Hyphen shares nothing with this group any more. Remove machines (Machines page) or create a new group.
storage-failed = Hyphen cannot save the state of the group on this disk (disk full or access denied). For safety, nothing is shared while saving fails; Hyphen retries automatically.
group-not-saved = Hyphen could not save this change (disk full or access denied): nothing changed. Try again.
# $cause is a complete sentence. The quoted text is the setting ui-direct-pairing.
strict-not-applied = "Require direct pairing" could not be turned on. { $cause }
group-file-corrupt = The group file of this machine is damaged: Hyphen has set it aside and no longer uses it. To get the group back, add this machine again from another machine of the group (Add a machine), or create a new group.
admission-lost-by = This machine is no longer part of the group: "{ $introducer }", the machine that had added it, was removed from the group without that addition being taken into account (an addition made during a network cut, or a stolen key). Hyphen shares nothing with this group any more. To come back: leave the group on this machine, then have it added again from another machine of the group (Add a machine).
admission-lost = This machine is no longer part of the group. Hyphen shares nothing with this group any more. To come back: leave the group on this machine, then have it added again from another machine of the group (Add a machine).
# $has_authors and $has_waiting are "yes" or "no"; $waits is "named" or "here".
removed-elsewhere = For the other machines of the group, this machine has been removed{ $has_authors ->
    [yes] { " " }by "{ $authors }"
   *[no] { "" }
}; { $waits ->
    [named] that removal is waiting here for your approval of "{ $waiting }"
   *[here] that removal is waiting for your approval here
}. Until then, this machine still shares with those that recognize it, but can neither add nor remove machines. To settle this: approve { $has_waiting ->
    [yes] "{ $waiting }"
   *[no] the pending changes
} (Machines page, "Approve"); if the removal is a mistake, then have this machine added again from another one, or create a new group.

# Shown next to the sharing switch of a machine, and as an error.
paused-named = Sharing paused: the removal of this machine was requested, and that removal is waiting for your approval. { -sharing-stays-paused }
paused-other = Sharing paused: a removal waiting for your approval also concerns this machine. { -sharing-stays-paused }
paused-named-waiting = Sharing paused: the removal of this machine is waiting here for your approval of "{ $waiting }". { -sharing-stays-paused }
paused-other-waiting = Sharing paused: a removal waiting here for your approval of "{ $waiting }" also concerns this machine. { -sharing-stays-paused }
paused-named-same = Sharing paused: "{ $waiting }" requested the removal of this machine, and that removal is waiting for your approval. { -sharing-stays-paused }
paused-other-same = Sharing paused: a removal requested by "{ $waiting }", waiting for your approval, also concerns this machine. { -sharing-stays-paused }
paused-named-authors = Sharing paused: "{ $authors }" requested the removal of this machine, and that removal is waiting here for your approval of "{ $waiting }". { -sharing-stays-paused }
paused-other-authors = Sharing paused: a removal requested by "{ $authors }", waiting here for your approval of "{ $waiting }", also concerns this machine. { -sharing-stays-paused }

approve-confirm = Approve "{ $name } ({ $short })"? The changes this machine has signed in the group, removals included, will apply here. This approval cannot be undone while you stay in this group.
strict-off-confirm = Turn off "Require direct pairing"? All pending changes will apply here immediately, removals included.
self-revoked = This machine was revoked from the group. Machines > New identity to add it again.

## Changes waiting for approval

pending-add-signer-waits = "{ $signer }" (introduced by another machine, not approved) added "{ $subject }" to the group. No effect here until you turn on sharing with "{ $signer }" (Machines page).
pending-revoke-signer-waits = "{ $signer }" (not approved) requested the removal of "{ $subject }". No effect here until you turn on sharing with "{ $signer }"; as a precaution, sharing with "{ $subject }" is paused while this removal is pending.
pending-revoke-me-signer-waits = "{ $signer }" (not approved) requested the removal of this machine. No effect until you approve it.
pending-add-after = "{ $signer }" added "{ $subject }" to the group after a change made by "{ $waiting }", which you have not approved. No effect here until you turn on sharing with "{ $waiting }".
pending-revoke-after = "{ $signer }" requested the removal of "{ $subject }" after a change made by "{ $waiting }", which you have not approved. No effect here until you turn on sharing with "{ $waiting }"; as a precaution, sharing with "{ $subject }" is paused while this removal is pending.
pending-revoke-me-after = "{ $signer }" requested the removal of this machine after a change made by "{ $waiting }", which you have not approved. No effect here until you turn on sharing with "{ $waiting }".
pending-add-unnamed = "{ $signer }" added "{ $subject }" to the group after a change you have not approved. No effect here until it is approved.
pending-revoke-unnamed = "{ $signer }" requested the removal of "{ $subject }" after a change you have not approved. No effect here until it is approved; as a precaution, sharing with "{ $subject }" is paused while this removal is pending.
pending-revoke-me-unnamed = "{ $signer }" requested the removal of this machine after a change you have not approved. No effect here until it is approved.

pending-summary = { $count ->
    [one] { $count } other change is waiting
   *[other] { $count } other changes are waiting
} for your approval (Machines page).
pending-more = And { $count ->
    [one] { $count } other pending change
   *[other] { $count } other pending changes
}.
joined-summary = { $count ->
    [one] { $count } other machine joined
   *[other] { $count } other machines joined
} the group (Machines page).
removed-summary = { $count ->
    [one] { $count } other machine was removed
   *[other] { $count } other machines were removed
} from the group (Machines page).

## New identity

rotation-not-in-group = Create a new identity? The machines that knew the old one will no longer recognize it. Hyphen will restart.
identity-created = New identity created: Hyphen is restarting.
rotation-reachable = Create a new identity? Hyphen will first retire the old identity of this machine with { $count } connected machine(s) of the group: if one of them confirms it (Hyphen waits up to 10 seconds), every machine of the group that receives this retirement will no longer accept the old key as a member; otherwise, Hyphen will ask you to check from another machine of the group that "{ $name }" is no longer listed. A copy of the old key could still remove machines, though: if it was stolen, create a new group. This machine will leave the group; you will have to add it again (Add a machine). Hyphen will restart.
rotation-unreachable = No other machine of the group is connected: the old identity cannot be retired now and the other machines will keep accepting it. Afterwards, remove "{ $name }" from another machine (Machines page, "Revoke"). Create a new identity anyway?
rotation-removed-elsewhere = { $has_authors ->
    [yes] This machine was removed from the group by "{ $authors }"
   *[no] Another machine removed this one from the group
} ({ $waits ->
    [named] removal waiting here for your approval of "{ $waiting }"
   *[here] removal waiting for your approval here
}): this machine cannot retire the old identity. Create a new identity anyway?
rotation-retired = Old identity retired (confirmed by "{ $machine }"). New identity created: Hyphen is restarting.
rotation-not-retired = New identity created, but the retirement of the old one was not confirmed: check from another machine of the group that "{ $name }" is no longer listed, otherwise remove it. Hyphen is restarting.
rotation-self-retired = The old identity of this machine has already signed its retirement from the group (interrupted operation). Create the new identity? If that retirement was not confirmed, check from another machine of the group that "{ $name }" is no longer listed, otherwise remove it (Machines page, "Revoke"). You will have to add this machine again (Add a machine). Hyphen will restart.
rotation-not-a-member = This machine is no longer a member of the group: there is nothing to retire. Create a new identity? You will then have to add this machine again from another machine of the group (Add a machine). Hyphen will restart.
rotation-saturated = The group log is full and this group shares nothing any more: there is nothing to retire. Create a new identity? You will have to create a new group and add your machines to it. Hyphen will restart.
rotation-log-full = The group log is full: the old identity cannot be retired, and no machine can be removed from this group any more. Create a new identity anyway? This group will keep accepting the old key: create a new group and add your machines to it. Hyphen will restart.
rotation-done-pair-again = New identity created: add this machine again from another machine of the group (Add a machine). Hyphen is restarting.
rotation-done-new-group = New identity created: create a new group and add your machines to it. Hyphen is restarting.
retirement-not-saved = Hyphen could not save the retirement of the old key (disk full or access denied): nothing changed. Try again.
retirement-maybe-saved = Hyphen could not confirm that the retirement of the old key was saved: it may already be recorded on this disk. No new identity was created and nothing is shared until the disk accepts the save; Hyphen retries automatically.
rotation-in-progress = A new identity is being created: try again in a few seconds.
rotation-aborted = The group changed while the new identity was being created: nothing was reset. Try again.
rotation-changed = The situation of the group has changed: confirm the new identity again.
rotation-retired-not-reset = Old identity retired (confirmed by "{ $machine }"), but the new identity could not be created: try again (Machines page, "New identity").

## Errors

error-no-group = This machine does not belong to any group.
error-already-in-group = This machine already belongs to a group: leave it first (Machines page).
error-not-member = This machine is not (or no longer) a member of the group.
error-self-revoke = This machine cannot revoke itself: use "Leave the group".
error-last-peer = The last machine of the group cannot be revoked.
error-pair-wrong-code = Pairing refused: wrong code.
error-pair-expired = No valid code is open on the other machine: on it, open "Add a machine" and click "Show a code".
error-pair-too-many-attempts = Pairing refused: too many attempts. { -new-code }
error-pair-protocol = Pairing failed: unexpected answer.
error-pair-io = Pairing failed: the connection could not be made or was interrupted.
error-pair-internal = Pairing failed: internal error on the other machine (the code was correct). { -new-code }
error-no-answer = No answer from the other machine: check the firewall rule and the Private network profile (see the installation guide).
error-port-unavailable = The network port is unavailable: another application may be using it.
error-unexpected-identity = Connection refused: the other machine did not present the expected identity.
error-connect = Could not connect to the other machine.
error-stopping = Hyphen is shutting down.
error-join-cancelled = Pairing cancelled: this machine left the group or changed identity during pairing.
error-join-in-progress = A request to join a group is in progress: wait for it to finish.
error-identity-reset = New identity created: Hyphen must restart before pairing this machine.
error-unreadable-identity = Unreadable identity: the key of this machine cannot be read (another Windows account, or files copied from another PC?). It was not replaced, because this machine belongs to a group. To start over, delete `group.pb` in the data folder and then start Hyphen again: a new identity will be created and the machine will have to be paired again.
error-unexpected = An unexpected error occurred (details are in the Hyphen logs).

## Network profile warning (pages "Add a machine" and "Join a group")

# $networks is the name of the connected network (several: separated by commas), as Windows shows it. "Public" and "Private" are the names of the Windows network profiles. Two buttons follow this text: "Switch to Private" and "Open Windows settings".
network-public = Public network profile ({ $networks }): the Hyphen firewall rule does not apply to it, so the other machines probably cannot reach this PC. If you trust this network (home, office), switch it to Private.

## Notifications

# $reason is one of the reason-… messages below (a complete clause ending with a period).
toast-paste-failed = Cannot paste: { $reason }
toast-image-not-received = Received image not transferred: { $reason }
toast-files-not-received = Received files not transferred: { $reason }
reason-source-gone = the source machine is no longer available or has copied something else.
reason-changed = the files changed on the source machine.
reason-busy = the source machine is busy.
reason-busy-retry = the source machine is busy, try again.
reason-timeout = the transfer timed out.
reason-no-space = not enough disk space.
reason-corrupt = the received data is invalid.
reason-io = the received files could not be written.
reason-image-changed = the image changed on the source machine.
reason-image-io = the received image could not be saved.
toast-too-large = Content not shared: too large.
toast-image-too-large = Image not shared: too large.
toast-files-too-large = Files not shared: more than 10,000 items, or over the maximum size while large files are off.
toast-files-unsupported = Files not shared: unsupported link, name or path, or unreadable file.
toast-text-only = Content not shared: text-only mode is on.
toast-over-user-cap = Received content refused: over the maximum size you set, or sent as large files while large files are off here.
toast-source-unresponsive = Copy not shared yet: a disk or network share is not responding. It will be shared as soon as it responds, unless the clipboard changes before then.
toast-joined = { $name } joined the group.
toast-joined-via = { $name } joined the group through { $via }.
# $joined is toast-joined or toast-joined-via, already complete.
toast-sharing-off = { $joined } Sharing is off: turn it on in Machines if you recognize this machine.
toast-revoked = { $name } was revoked from the group.
toast-incompatible = { $name } runs an incompatible version of Hyphen: update it.
toast-received = Content received from { $name }.

## Updates

update-blocked-by-policy = Update blocked by your organization's policy.
update-install-failed = The update could not be installed. Hyphen restarts in its current version.
update-ready = Update { $version } is ready.
update-download-failed = The update could not be downloaded or verified. Nothing was installed; it will be tried again at the next check.
update-status-policy = Automatic updates are turned off by your organization's policy (Intune / GPO).
update-status-setting = Automatic updates are turned off in the settings.
update-status-not-configured = Automatic updates are not configured for this version.
update-status-ready = Update { $version } is ready: icon menu > Install update.
update-status-enabled = Automatic updates are on.

## Deskflow reminder

# $tool is the name of a keyboard and mouse sharing program (Deskflow or a relative).
deskflow-reminder = { $tool } is installed on this machine. Turn off its clipboard sharing ({ $tool }: Server Settings > untick "Share clipboard") to avoid conflicts with Hyphen. See the Hyphen Deskflow guide.

## Start-up message boxes

already-running = Hyphen is already running for your Windows account: its icon is in the notification area (or in another of your Windows sessions).
start-failed-data-dir = Hyphen could not start: data folder not found ({ $error }).
start-failed-lock = Hyphen could not start: instance lock unavailable ({ $error }).
start-failed-clipboard = Hyphen could not start: the Windows clipboard is not accessible ({ $error }).
start-failed-icon = Hyphen could not start: icon unavailable ({ $error }).
start-failed-other = Hyphen could not start: { $error }.
# Followed by a blank line and a complete sentence explaining why.
start-failed = Hyphen could not start.
# "port = { $other }" is a line of config.toml: do not translate "port".
port-in-use = UDP port { $port } is already in use on this machine, perhaps by Hyphen opened by another Windows user, or by another application. Close the other instance, or choose another port: add or change the line "port = { $other }" in { $path } (create the file if it does not exist), then start Hyphen again.
restart-failed = Hyphen could not restart ({ $error }). Start it again from the Start menu.

## Settings window page (ui-: sent to the window; plain variables only, no selectors)

ui-nav-label = Pages
ui-page-settings = Settings
ui-page-machines = Machines
ui-page-add = Add a machine
ui-page-join = Join a group
ui-page-about = About
ui-old-group-banner = Old group (Hyphen 0.1) closed: update every machine, then create a new group or join one.
ui-unexpected-error = Unexpected error.

ui-language = Language
ui-language-system = Same as Windows
ui-device-name = Machine name
ui-device-name-help = Leave the group to rename this machine.
ui-port = Network port (UDP)
ui-zoom = Window zoom (%, 50 to 200)
ui-zoom-help = 100 is the size the window was drawn for. Applied when you save.
ui-file-cap = Maximum size of files pasted anywhere, and of large images (MiB, 1 to 50)
ui-file-cap-help = Inline content: 2 MiB at most; files: 10,000 items at most.
ui-large-files = Large files: above this size, offer them for pasting in File Explorer
ui-large-files-locked = Set by your organization's policy.
ui-text-expiry = Clear received text after a delay
ui-text-expiry-secs = Clearing delay (seconds, 10 to 600)
ui-excluded-apps = Excluded applications (one per line, for example KeePass.exe)
ui-file-transfer = Pasting files
ui-file-transfer-deferred = on demand (recommended)
ui-file-transfer-immediate = as soon as received (large files stay on demand)
ui-group-machine = This machine
ui-group-sharing = Sharing
ui-group-security = Security
ui-group-windows = Windows
ui-text-only = Text only: share no files, images or formatting
ui-direct-pairing = Require direct pairing (a machine introduced by another gets no sharing until you agree)
ui-notify-received = Notify me when content is received from another machine
ui-autostart = Start Hyphen at sign-in
ui-updates = Install updates automatically
ui-updates-locked = Turned off by your organization's policy.
ui-save = Save
ui-settings-not-loaded = The settings could not be read: reopen the window.
ui-settings-reloaded-check = Settings read again from config.toml: check them, then save again.
ui-settings-reloaded = Settings read again from config.toml.
ui-settings-invalid = Settings not saved: correct the fields marked below.
ui-settings-restart = Restart Hyphen to apply the changes.
ui-settings-saved = Settings saved.

ui-pending-title = Changes waiting for your approval
ui-not-in-group = This machine is in no group. To create one, use "Add a machine"; to join one, "Join a group".
ui-alone-in-group = This machine is alone in its group. To add one, use "Add a machine". To join another group, leave this one first.
# Shown instead of the "Revoke" button in a group of two machines.
ui-two-machines = In a group of two machines, neither can be revoked. To stop sharing with the other one, use "Leave the group".
ui-leave-group = Leave the group
ui-new-identity = New identity
ui-introducer-revoked = introduced by a revoked machine: check it
ui-this-machine = this machine
ui-connected = connected
ui-disconnected = disconnected
# $state is ui-this-machine, ui-connected or ui-disconnected.
ui-sharing-paused = { $state }, sharing paused
ui-share = Share the clipboard
ui-share-with = Share the clipboard with { $name }
ui-revoke = Revoke
ui-revoke-name = Revoke { $name }
ui-approve = Approve
ui-approve-name = Approve { $name } { $short }
ui-approved = { $name } has been approved.
ui-revoke-confirm = Revoke { $name }? It will no longer be able to connect to the group.
ui-revoked = { $name } has been revoked.
ui-leave-confirm = Leave the group? This machine will no longer share the clipboard with the others.
ui-left-group = This machine left the group.
ui-rotating = Creating a new identity…

# Read aloud by screen readers just before the code.
ui-code-label = Pairing code:
ui-code-countdown = Code valid for another { $minutes } min { $seconds } s.
ui-add-help = On the other machine: Join a group, then type this code.
ui-code-expired = Code expired
ui-add-intro = Use this page on the machine that invites another one: "Show a code" lets it into this machine's group (the group is created if there is none yet). On the machine to be added, open "Join a group" instead.
ui-show-code = Show a code
ui-member-joined = { $name } joined the group.

ui-join-in-group = This machine is in a group. To join another one, leave this one first (Machines page, "Leave the group").
ui-join-machine = Machine of the group
ui-nearby-searching = Looking for nearby machines…
ui-nearby-none = No nearby machine detected for now. You can enter its address.
ui-join-by-address = Address (IP or name, port optional)
ui-address-label = Address of the machine
ui-address-placeholder = 192.168.1.5 or office-pc:47600
ui-join-code = 6-digit code shown on the other machine
ui-join = Join
ui-join-no-target = Choose a nearby machine or enter an address.
ui-join-no-address = Enter the address of the other machine.
ui-join-bad-code = The code has 6 digits.
ui-joining = Connecting…
ui-joined = This machine joined the group.
# The buttons of the Public network warning. "Private" is the name of a Windows network profile.
ui-network-make-private = Switch to Private
ui-network-open-settings = Open Windows settings
ui-network-help = Can't find the other machine, or it does not answer? Check that the network is Private on both PCs.
ui-network-private-done = The network is now Private. If the other machine shows the same warning, do the same there.
ui-network-private-declined = Nothing was changed: the permission request was declined.
ui-network-private-failed = The network could not be switched to Private. You can do it in the Windows settings.
ui-network-private-changed = The network changed while the request was pending, so it was not switched. Check the warning, then try again.

ui-version = Version
ui-update-status = Updates
ui-deskflow-title = Deskflow (shared keyboard and mouse)
ui-deskflow-intro = If you use Deskflow with Hyphen, check these three points:
# The three points below are a bold title followed by the rest of the sentence.
ui-deskflow-tls-title = TLS turned on
ui-deskflow-tls = , and the certificate fingerprint compared on both machines at the first pairing;
ui-deskflow-clipboard-title = clipboard sharing turned off
ui-deskflow-clipboard = { " " }in Deskflow (Server Settings), otherwise both tools write to the clipboard and send each other's copies back;
ui-deskflow-lan-title = local network only
ui-deskflow-lan = : never open the Deskflow port outside the local network (firewall, Private profile).
ui-deskflow-warning = The Deskflow server can type on the other machines' keyboards: protect it like full access. The detailed guide is in the Hyphen Deskflow documentation.
