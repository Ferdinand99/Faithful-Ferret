# Operating a Faithful Ferret server

Notes for the person who runs the server. The server is one container with one SQLite database in its data
directory (`FERRET_DATA_DIR`, `/data` in the image). It makes its own backup sets, an optional second container copies
them off the machine, encrypted, and a restore is one command. This file says how each of those works, what to check
before real data goes in, and what to do when something goes wrong.

There are two kinds of stack in the repository:

* **The test stack** (`docker/compose.ferret-test.yml`) holds disposable test data. It is never given real data.
* **The stack for real data** (`docker/compose.ferret-home.yml`, started with `scripts/ferret-home.sh`) runs a release
  image only, publishes the server on the loopback address of its host and nowhere else, and has the copy container.
  `docker/compose.ferret-drill.yml` is a throwaway copy of that template with test data, for rehearsing a restore.

In the commands below `<service>` is the service of your compose file (`ferret-home-app` on the stack for real data,
`ferret-test-app` on the test stack) and `<compose>` stands for the whole compose invocation of that stack, for example
`docker compose -p ferret-home -f docker/compose.ferret-home.yml`. The stack for real data takes its image from the
digest that `scripts/ferret-home.sh up` wrote in `docker/home-image`: put its `FERRET_IMAGE=` value in the environment
before you run a `<compose>` command by hand. The entrypoint already runs `ferret`, so do not type `ferret` after the
service name.

## Backup

The server writes a backup set every 24 hours (`FERRET_BACKUP_EVERY_HOURS`, 1 to 168; the first one 15 minutes after it
starts) and right after every change of the master password, every recovery and every new recovery key, so that the
newest set always holds the newest unlock methods. "Take a backup now" on the Backup page of the admin pages asks for
one at once; it starts in about a minute.

* **A set** is a folder named with its time (`20261120T010000Z`) in the backup folder (`FERRET_BACKUP_DIR`; the default
  is `backups/auto` under the data directory, and on the stack for real data a volume of its own, `/backups`). It holds
  the database (made with `VACUUM INTO`, so it is consistent while the server runs), `opaque_setup`, `prelogin_secret`,
  `session.key` and `MANIFEST.json`. Without the three secret files nobody can sign in after a restore, so a set that
  lacks one is refused. The set is written under a temporary name and renamed when it is complete, so a set that is
  listed is whole.
* **Every set is checked after it is written** (opened read-only, `integrity_check`, the files against the manifest,
  the fingerprint of the setup, the migrations). Only a set that passes counts as good. If there is less free space
  than twice the database, the run is marked failed and no older set is touched.
* **Retention.** A set is kept while it is younger than `FERRET_BACKUP_KEEP_DAYS` (30 by default, 1 to 365), and the
  three newest verified sets are always kept, however old, by their creation time (the name only breaks a tie). A set
  that was never finished is not listed and is removed after a day. A set holds every account as it was when the set
  was made, so an account that is deleted later stays in the older sets (and in their encrypted copies) until they run
  out under this rule.
* **The Backup page** shows the state, the last good time, the last failure as a fixed code with a sentence, the number
  of sets, the last message to the monitor and the next run. It never shows a path, a set name or the monitor's address.
* **The monitor.** After every checked set the server sends one push to an uptime monitor: set `FERRET_BACKUP_PUSH_URL`
  to the push URL of a "push" monitor with an interval of 24 hours plus a grace period of two hours. The URL is a secret:
  it belongs in the environment file, is never logged and is never shown. No push in time makes the monitor alert you.
  There is no health path to poll, because the stack for real data accepts nothing from outside.
* **By hand** (the commands change nothing that exists, so they need no `--yes`): `backup list`, `backup verify <set>`
  and `backup create`. `backup create` needs the server to be stopped, because it takes the lock of the data directory.

A backup set on the same disk is not a backup against losing the disk, and a set together with its secret files lets
whoever takes the machine try master passwords at the cost of one Argon2id per try (the secret key stops that). So copy
the sets off the machine, and encrypted.

## The encrypted copy off the machine

The copy container (`ferret-home-copy`) reads the backup folder read-only and never writes into it. For every new set it
packs the folder with `tar`, encrypts it with `age` to a **public** key that you own, writes `<set>.tar.age` and
`<set>.tar.age.sha256` to an SFTP target, reads the file back from the target and checks it there (the SHA-256 is the
one it made, and the file is an age file), trims the target by the retention rule above (`FERRET_COPY_KEEP_DAYS`, 30 by
default, and the three newest always stay), and only then pushes to its own monitor. A plain set never leaves the machine.
`age` is a separate, widely used tool; Ferret adds no cryptography of its own here. The container refuses to run if it
finds an age secret key in its environment or if the backup folder is writable. It runs on a network of its own and cannot
reach the app's ports: it is on its own network (`ferret-home-copy-net`, 172.30.251.16/28), and the private resource to the
SFTP target is reached from that network. It mounts only the backup volume (read-only) and its SSH key. A host that already
uses that subnet must change it, together with the address of the copy container in `docker/compose.ferret-home.yml`.

**Size limit.** One copy cycle holds the encrypted set and the copy that is read back from the target in the container's work
space, a memory-backed folder (`/work`, 768 MiB on the stack for real data) that counts against the container's memory limit
(1 GiB). A database that passes about 300 MiB therefore makes every copy fail, and the copy monitor alerts when that happens
(it fails safe). Before that point, raise the size of `/work` and `mem_limit` of `ferret-home-copy` in
`docker/compose.ferret-home.yml`. The same holds for opening a copy by hand: you need room for the packed set and its files.

What you set up before the first start:

1. **An age key pair, made off the server.** On a machine of yours: `age-keygen -o ferret-backup-key.txt`. The line that
   starts with `age1` is the public key and goes in `docker/copy.env` as `FERRET_BACKUP_AGE_RECIPIENT`. The file itself,
   which holds the secret key, never goes to the server. Keep it (and a copy of it) in a password manager or on paper in a
   safe place: without it the copies cannot be opened, and nobody can recover it for you.
2. **An SFTP target** with an account that logs in with a key only and is locked to one folder (no shell, no
   forwarding), on a port of its own. Put its address, port and user in `docker/copy.env`, and the folder as
   `FERRET_COPY_SFTP_DIR`. The private SSH key of that account is the file `docker/secrets/copy_sftp_key` (owned by uid 1000,
   mode `0400`), and its public key goes in the account's `authorized_keys` on the target.
3. **The host key of the target**, read on the target itself (its `.pub` file) and put in `FERRET_COPY_SFTP_HOST_KEY`.
   Never take it with `ssh-keyscan` over the same path the copy will use: that is trust on first use. The copy container
   refuses a host that shows another key.
4. **A second push monitor** for the copies (`FERRET_COPY_PUSH_URL`, https only), with the same interval and grace.
5. **A snapshot of the copy folder on the target**, if its file system can make them (ZFS or btrfs). The copy container
   can delete its own old copies and the server can delete its own sets, so nothing in this release protects you from
   ransomware on the machine that runs both; a snapshot that the account cannot reach does. A job on the target that
   copies (never moves) the files into a folder the copy account cannot write also works. Moving them would make the
   container upload everything again.

### Opening a copy with your key

On a machine that holds your age key (never on the server), with the files of a copy at hand:

```
sha256sum -c 20261120T010000Z.tar.age.sha256        # the file is the one that was written
age -d -i ferret-backup-key.txt 20261120T010000Z.tar.age | tar -x
```

The second command makes a folder `20261120T010000Z/` with the files of the set. `ferret backup verify
20261120T010000Z` (run through the image, with the folder mounted read-only) checks it as a restore would. Opening a
copy with your key is the proof that the key is the right one; do it once before you depend on it, and once more after
any change of key.

## Restoring a backup set

A restore needs a stopped server and one command. It puts a whole set in place, brings it up to the migrations of the
build you run, raises the restore epoch, ends every session and every pending sign-in code, signs out every device that
has tokens (it deletes their tokens and revokes the devices), and starts nothing. Every device then signs in again with
the master password, and browsers that have synced before see "the server was restored from an older backup" and
offer to accept the older state.

1. **Stop the server.** The command takes an exclusive lock on `ferret.lock` in the data directory and refuses while a
   server holds it. It also refuses unless the user that runs it owns the data directory, so run it with
   `<compose> run --rm --no-deps <service> …` (the entrypoint drops to the user that the data directory belongs to) and not with `exec` as root.
2. **Make the set readable by the container.** A set on the backup volume is at `/backups/<set>`. A set you opened
   from an encrypted copy needs a folder the container can read, mounted read-only (a volume or a bind mount, for
   example at `/restore-in`). The command copies a set nowhere but into the data directory, and needs room for twice the
   size of the set's files there.
3. **Restore:**

   ```
   <compose> run --rm --no-deps <service> backup restore --from /backups/20261120T010000Z --yes
   ```

   Without `--yes` it changes nothing. Before anything is written it checks the set (the files, the fingerprint, a
   newer migration than this build knows, a trigger or view that the schema does not have) and refuses a set that does
   not pass; nothing has changed then. It prints the new restore epoch, how many sessions it ended, how many devices it
   signed out, how many pending invitations it revoked, how many shares it paused, how many accounts got the restore in
   their log, and the folder the old files went to, for example `restored 2 vaults: restore epoch is now 1763640000, 4
   sessions ended, 2 devices signed out, 1 invitation revoked, 3 shares paused, the restore is in the log of 2 accounts,
   the files that were there are in <data>/pre-restore-<time>`. If it warns that the epoch of the data that was there
   could not be read, follow the warning: bump again with `--at-least` above any epoch clients may have seen, before you
   start the server.
4. **Start the server** and ask the users to reload every open vault tab: a tab loaded before a deploy still runs the
   old scripts, and those refuse the answers of a newer server. If the restore paused shares, ask the people who share
   items to open **Sharing** in the web vault or the extension and go over them (see [sharing](#sharing-between-accounts)
   below): nothing they shared is visible to the recipients again until they do.
5. **Check the Users page** of the admin pages (below). The accounts are as the set had them: an account that was
   disabled after the set was made is **active again**, and an account that was deleted after it is back with its
   vault. Disable or delete them again. Every invitation that was open in the set is revoked by the restore (a link that
   was revoked or used after the set was made must not come back to life), so make new links for anyone who has not
   joined yet. Each account's Activity page in the web vault shows "Server restored from a backup".
6. **Delete the folder `pre-restore-<time>/`** in the data directory once you are satisfied. The command moves the old
   database and the old secret files there and never deletes them; they hold everything the old server held.

### The marker, and what to do when a restore is cut off

The restore works in steps (copy the set into a staging folder inside the data directory, check it, migrate it, raise
the epoch and end the sessions, move the live files aside, put the staged files in place, clean up). Before it moves
anything it writes the marker file `RESTORE_IN_PROGRESS` in the data directory, and the server, `restore-epoch bump` and
`backup create` refuse to start while the marker is there. That is what makes a restore that was cut off (a power cut, a
full disk, a killed command) safe: the server never starts on half a restore and never creates a new, empty database with
new keys.

When the command says the restore is not finished:

* **Run the same command again** (with the same `--from`). It goes on from the step that is stored in the marker. Before
  the epoch has been raised it may be given a higher `--at-least`, never a lower one; after that a higher `--at-least` is
  refused.
* **Or undo it:** `<compose> run --rm --no-deps <service> backup restore --abort --yes`. It puts the moved files
  back and removes the staging folder and the marker. Running the abort again after it was cut off is safe: it goes on
  and never touches data that is already back. When an error message itself names `--abort` (an abort that is under way,
  or files that are not all in place), use that and not the rerun.
* A restore that fails before the epoch step removes its staging folder and its marker by itself, and the message says
  that the data directory was not changed.
* Empty `-wal` and `-shm` files that the server leaves are harmless.

### The restore epoch

Clients keep a counter, the *restore epoch*, that only a restore raises. A client that sees the epoch go up while the
vault went back accepts the older state only after the user chooses it. **The new epoch is
`max(stored + 1, now, at_least)`** for every vault: one more than the epoch in the database you restored, or the
server's clock in Unix seconds, or the number you give with `--at-least`, whichever is largest. `ferret backup restore` also keeps
the epoch above the highest epoch of the data it replaces (that epoch plus one), which is why it warns when it cannot read
it. The epoch therefore does not
land on one that browsers have already stored, even when you restore a set that is older than an earlier restore, as long as
the clock is right.

It rests on the server's clock. If the clock has gone backwards (so that `now` is below an epoch that browsers saw), give
`--at-least` a number above the highest epoch that any earlier restore printed:

```
<compose> run --rm --no-deps <service> backup restore --from /backups/<set> --yes --at-least 1900000000
```

If users nevertheless see a notice that "this looks like a rollback" after a restore, stop the server, run
`restore-epoch bump --yes --at-least <a higher number>` (below), start it, and tell them to press "Try again". Nobody
should press "Forget this server" for it: that removes the changes of that device that were not sent yet.

### A data directory that was put back by hand

If you restored the files some other way (a snapshot of the volume, for example), the data directory has no bump yet.
Do it with the server stopped:

1. Remove the database files and the three secret files from the data directory first, in particular `ferret.sqlite-wal` and
   `ferret.sqlite-shm` (leave the backup sets alone; with the default `FERRET_BACKUP_DIR` they are under `backups/auto` in the
   data directory, so do not empty the directory as a whole), then
   copy the backup in. If an older `ferret.sqlite` is copied over a newer one while the newer `-wal` and `-shm` stay,
   SQLite replays that log onto the older file and the result is a mixed, probably corrupt database.
2. Raise the epoch with the same image and data directory:

   ```
   <compose> run --rm --no-deps <service> restore-epoch bump --yes
   ```

   It uses the same rule as the restore (`--at-least <n>` works too) and ends everything that the copy brought back, exactly
   like `ferret backup restore`: every session, hand-over, login state and pending registration, every pending sign-in code,
   every pending invitation, every device token (the devices are revoked and their tokens deleted), and a raised
   `session_version` for every user, and every share paused (as after a restore, see
   [sharing](#sharing-between-accounts) below), all in the same transaction as the bump, which also writes the restore in
   the log of every account. It prints the new epoch and what it ended, for example `restore epoch is now 1763640000 (2
   vaults raised); 4 sessions ended, 2 sign-in codes revoked, 1 invitation revoked, 3 devices signed out, 3 shares
   paused; the restore is in the log of 2 accounts`. Without `--yes` it changes nothing. After a restore by hand, a volume snapshot or a rollback
   (below), everyone therefore signs in again, every device with tokens signs in again with the master password, and a
   sign-in code or an invitation that was made before has to be made again. A bump right
   after `ferret backup restore` only logs everyone out once more (and writes the restore in the logs a second time), which
   is harmless.
3. Start the server, and check the Users page as after a restore (step 5 above): the copy brought the accounts back as
   they were when it was made.

A bump needs a database that has every migration of the build you run. A backup that was made before the migrations of this
build (for example before `0006`, which added `restore_seq`, or before `0007`; every backup of the first milestone is older than
both) is refused with `the database is
missing the migrations …: start the server once to migrate it, stop it, and run this again`. Do that with the ports
closed to users; open tabs can show the rollback notice until the bump. `ferret backup restore` migrates a set by itself,
in its staging folder, so this does not apply to it.

On the throwaway stacks the repository has helper scripts that take a snapshot of the data volume and put it back with
the bump, for rehearsals. They are for those stacks only and are never run by a test.

## The one-time sign-in code

When the administrator has forgotten the master password, OPAQUE cannot run, so the account is recovered with a
one-time code, the recovery key and the pages of the emergency sheet (a new browser needs both pages).

* **Make a code** on the Users page of the admin pages for another person ("Make a sign-in code" in the row of the
  account; the page refuses a code for your own account and for another administrator, so the administrator uses the
  command), or, while the server runs, on its host:

  ```
  docker compose exec -u 1000:1000 <service> ferret sign-in-code issue --email you@example.org --yes
  ```

  It prints the code and the time it is good until. Whoever has a shell on the server can do this, so such a person can
  reset the sign-in of an account, never open a vault.
* **Every code is logged** in the log of the account it is for, right after it is made: from the Users page with the
  administrator's e-mail, from the command as "server command". If that line cannot be written, the code is revoked
  again and the page or the command says that no code was made. The person sees the line on the Activity page of the
  web vault and a notice at the next unlock, and the redeemed code is logged too. The page shows a code once, on a page
  that is not cached; give it to the person yourself.
* **A code is good for 24 hours and once.** A newer code for the same user replaces it, every successful sign-in
  revokes it, and a restore of the server revokes every pending code.
* **It is typed in one place only:** `https://vault.example.org/vault/#/recover`, with the e-mail address of the account.
  The admin pages redirect the kit's own sign-in-code pages there, so nothing asks for the master password that was
  forgotten.
* **Redeeming ends every other session of the account at once** and signs out every device with tokens, also a session that
  is in the middle of a change of master password (that change then fails with "session ended"). The recovery session it opens lasts 30 minutes.
* **Every try counts**, a good code too: 5 per hour for one typed e-mail address from one network address, and 10 a minute
  from one network address. A try that was throttled does not count, and the throttled answer (`429`) says nothing about
  whether the account exists. The count is kept for the typed e-mail address and the network address together, so someone at
  another address cannot keep the real code from working. People behind the same public address (a shared NAT or proxy), and
  callers whose address cannot be read, share one count. If you are throttled, wait, or restart the server (the counts are in
  memory).

## Accounts, invitations and the Users page

The first account, the one made with the setup token, is the administrator. Registration is closed after it: every
other account is made from an invitation. The **Users** page of the admin pages (`/settings/accounts`, administrators
only; the kit's own `/settings/users` sends you there) lists the accounts, the open invitations and the pending sign-in
codes. It shows the e-mail, when the account was made and last signed in, its devices (devices with a token and browsers
with a live session), the number of items and the space they take, its status, and two-factor sign-in, which is always
off (the master password and the secret key protect a vault here). It never shows what is in a vault, and nobody on the
server can read or change a master password.

* **An invitation** is a link, `https://vault.example.org/vault/setup#invite=<token>`, made with "Invite someone". The
  token is in the part after `#`, so it never reaches a server log or a `Referer`; the database holds only its SHA-256.
  The page shows the link once, on a page that is not cached: copy it and give it to the person yourself. Anyone who has
  the link can make the account, so send it only to the person you mean. It works once, for 7 days, and at most 50 can be
  open at once. "Send again" makes a new link and stops the old one; "Revoke" stops it at once, also for a person who is
  in the middle of signing up with it. The person opens the link, sees who invited them, chooses a master password, gets
  a secret key and the emergency sheet, and has an account and a vault of their own. An invited account is a normal user,
  never an administrator.
* **What needs your master password again.** Inviting someone, sending an invitation again, making a sign-in code,
  enabling an account and deleting one give access, so the page asks you to confirm it is you (the master password on
  the vault address) first. Revoking an invitation, disabling an account and signing it out everywhere only take access
  away, so they do not. A confirmation holds for a few minutes, but making a sign-in code and deleting an account use it
  up: the next code or deletion asks again, so one confirmation never makes codes for every account. No action works on
  your own account or on another administrator.
* **Sign-in code**: see [the one-time sign-in code](#the-one-time-sign-in-code) above.
* **Disable** stops the account from signing in and ends every session, device and sign-in code of it at once. **Enable**
  lets it sign in again; its devices sign in again with the master password. **Sign out everywhere** ends every session,
  device and code of the account and leaves it active.
* **Delete for good** is two steps, so that nothing is lost by mistake: disable the account first, then, once a good
  backup set has been made after the account was disabled ("Take a backup now" on the Backup page), delete it with its
  e-mail typed in and your master password. That removes the account, its vault with everything in it and its log.
  **The account stays in the backup sets** that were made before the deletion, and in their encrypted copies, until
  those run out under the retention rules (`FERRET_BACKUP_KEEP_DAYS` and `FERRET_COPY_KEEP_DAYS`, 30 days by default;
  the three newest sets are kept in any case), and a restore of such a set brings it back. If the person asked for the
  data to be gone, tell them it is gone from backups only when the last of those sets has run out. Before the e-mail is
  typed, the deletion step says what the account shares: "Sharing: it shares N items with M people, and has received K.
  Deleting it ends these shares." (see [sharing](#sharing-between-accounts) below).
* **The log.** Every action on another account is written in that account's log, in the same transaction as the change
  (a sign-in code right after it, see above), with the administrator's e-mail, and the person sees it on the
  **Activity** page of the web vault. A deletion leaves no log of the account (the log goes with it); the server's own
  log has one line with the administrator's and the account's ids and the time, and each account that shared with it or
  received from it gets "Shares ended" in its log (below). No page and no route can change or delete a line of the log.

## Sharing between accounts

A person can share an item of their vault with another account on the same server, in the web vault or in the browser
extension. Both compare a 30-digit sharing code once (on a call or face to face), and the recipient sees the item, read
only, beside their own, until the person who shares stops it. The item stays encrypted: the server stores the item key
sealed to the recipient's public key and the signatures that let the recipient check it, and it cannot open, change or
redirect a share (the design is in `docs/design/phase-1-security-design.md`, § 4.4, § 4.5 and § 8.9).

* **Sharing keys.** An account gets its sharing keys the first time it opens its vault in a client of this version (the
  web vault, or an extension of the same version). Until then it cannot receive a share: the person who wants to share
  with it is told that it "has no sharing keys yet" and that the person needs to open their vault once before anyone can
  share with them (someone who just joined by invitation, for example). Nothing is needed on the server for this.
* **What you see as the administrator.** Nothing of the shares themselves: there is no action on shares, and the Users
  page shows no share and no shared item. Only the deletion step shows the counts (above). Making, stopping and
  continuing a share are the account's own.
* **Disable** leaves the shares in place, both ways. A disabled recipient reads nothing until they are enabled (their sessions
  and devices ended), and the items of a disabled person who shares stay shared at their last version. Nobody can start a
  new share with a disabled account.
* **Deleting an account ends its shares**, both ways, in the same step: its shares, its sharing keys and its contacts go
  with it. Each account that shared items with it or received items from it gets "Shares ended: an account you shared
  with was deleted" on its Activity page, with your e-mail. The items it shared leave its recipients' lists at their next
  sync, and the client of a person who shared with it gives those items a new key at their next sync, so the deleted
  account's old key opens nothing written afterwards. The shares stay in the backup sets made before the deletion, like the rest of the account.
* **Backups hold the shares.** The sharing tables are in the database, so every backup set has them and nothing extra is
  set up. A set made before the upgrade to this version restores into it with no shares.
* **A restore pauses every share.** `ferret backup restore` and `restore-epoch bump` pause every share in the same step
  that raises the restore epoch, and print how many (`3 shares paused`); the server's log says `the restore paused every
  share`. A paused share is not shown to its recipient, so a share that was stopped after the set was made does not come
  back to life. The person who shares sees "The server was restored. 3 shares wait: review them", and under **Sharing**
  each paused share has "Continue sharing" and "Stop sharing". Both give the item a new key before anyone sees it again.
  So after a restore, **ask the people who share to open Sharing and go over their shares**; there is nothing for you to
  resume on the server. A set made before an account rotated its sharing keys, or before it had any, brings back the
  older keys: its devices then make newer ones, and its contacts see "Key changed" and compare the codes again. That is
  expected after a restore, and their contacts may also see "The data of <e-mail> was restored".
* **Older clients.** The upgrade adds sharing beside what is there, and an older extension or an older tab that stays
  open keeps working: it shows no shared item and nothing wrong. An older client of a person who shares can still edit
  and delete their own shared item. An edit reaches the recipients when a client of this version of theirs next syncs (it
  signs the new version for them; until then they keep the last version that person signed), and a deletion ends the share. Ask
  everyone to update the extension, and to reload open vault tabs after the upgrade, as after any deploy.
* **Sharing keys can be replaced** by each person under **Sharing**, "Replace my sharing keys", in the web vault or in the
  extension. Their contacts then see "Key changed" and compare the codes again; nothing is needed on the server. If someone
  fears that a web vault served to them was changed, they replace the keys from the extension and compare again there.
* **A recipient cannot end a share**, only the person who shares can. Someone who does not want what a person shares with
  them removes that person as a contact under **Sharing**: those shares then stay hidden. One account can share at most
  200 items with another.
* **Limits.** At most 10 recipients per item, 1 000 shares out and 1 000 in per account, 200 from one account to another,
  100 contacts per account, and 20 lookups of an e-mail a minute per account. The e-mail of a lookup is never in an
  address or a log line.

## The stack for real data

The stack never gets real data before the checks in the last section of this file are done, and nothing on it is started
without an explicit yes: `scripts/ferret-home.sh up <release tag> --yes-ferret-home`. The script refuses unless the tag is
a release of this checkout, the image of that release exists for this machine's architecture and for arm64, its
signature verifies (`cosign` 3 or newer, or `--no-cosign`, which is said openly and recorded), the image's revision label is the
commit of the tag, the image has no test features (a release has the cargo features `passkey-import` and `quick-unlock` and nothing else; the release before the passkey provider had `quick-unlock` alone, and the script still starts it), and the compose file passes its own check
(`scripts/ferret-home.sh config`). It then runs the image by digest and writes the digest down. The header of the compose
file has the full list of what the host needs (Docker 28 or newer, buildx, compose v2, git with the tags, node).

**cosign 3 is required.** The release workflow signs the images with cosign 3, and cosign 2 answers "no signatures
found" for them, so it would refuse a good image. The script reads the version of the `cosign` on the path before it
pulls anything and refuses one older than 3, with a message that says so; install cosign 3 (`cosign version` shows
`GitVersion: v3…`), or start openly without the check with `--no-cosign`.

* **No ports but two, and those on loopback.** The server is published on `127.0.0.1:3041` (the vault) and
  `127.0.0.1:3040` (the admin pages) and nowhere else, never on `0.0.0.0` and never on an address of the LAN. The stack
  has a network of its own with a fixed subnet and gateway. A connection from the host to a published loopback port
  reaches the container from that gateway, so `FERRET_TRUSTED_PROXIES` is exactly the gateway: what the proxy on the host
  forwards in `X-Forwarded-*` is believed, and nothing else is. (The server refuses a gateway that ends in `.1` inside
  Docker's address pools; change subnet and gateway together.) Your reverse proxy on the host points
  `https://vault.example.org` at `http://127.0.0.1:3041` and `https://admin.example.org` at `http://127.0.0.1:3040`. The
  two public names must differ, because cookies do not tell ports apart.
  The admin address itself is the entry point: opening it takes an administrator to the admin pages, through the
  sign-in on the vault address when there is no session yet.
* **The rules that keep trusting the gateway safe.** The server believes `X-Forwarded-For` and `X-Forwarded-Proto` from the
  gateway, and only processes on the host can reach the loopback ports. Anything that lets a remote client connect to
  those ports through the tunnel client's own network path, instead of through the proxy's web layer, makes every such
  client "the proxy":
  * **Never make a raw TCP or UDP resource for port 3040 or 3041** on the tunnel's site for this host, and never give
    client access (for example an Olm client) or a private resource on that site that reaches the host or its loopback
    address. A forged `X-Forwarded-For` would then be believed (the throttles and the https check are defeated), and a
    sign-in in front of the admin pages would be bypassed. If that site is shared with other apps, look at what is on it
    first.
  * **The private resource from the host toward the backup target is limited to the SFTP host and port.** Containers on
    the host, the app included, reach it through the host's routes.
  * **A raw TCP fallback toward the target must never expose the target's main `sshd`:** use a dedicated SFTP-only server
    (the copy account only, no passwords, a chroot folder, `ForceCommand internal-sftp`, no forwarding) on a port of its own.
  * **Read the host key on the target itself** (above), never through the tunnel.
* **After the first start**, send one request through the public address of the vault with a forged
  `X-Forwarded-For` header and look at what the server recorded (`scripts/ferret-home.sh status` shows the peers and
  the addresses it has seen): the client address must be the real one, not the forged one. The server logs one line for each
  new peer address only while the peer log is on. It is off by default on the stack for real data, because IP addresses
  should not be kept longer than needed. For this check start the stack with
  `FERRET_HOME_LOG_PEERS=1 scripts/ferret-home.sh up <release tag> --yes-ferret-home`, send the request, read
  `scripts/ferret-home.sh status` (it says whether the log is on), and then run `up` again without the variable, so the log is
  off again. If the forged one shows, the
  proxy passes the client's value on as the entry the server believes; fix that before any real use.
* **Residual risk, accepted:** any process on the host that can open a connection to the loopback ports counts as the
  proxy. They are the host's own processes. Allowing only the tunnel client's user to connect to them (an `iptables` match on the user id
  of the process, on `OUTPUT`) is an optional hardening.
* **Settings and secrets.** The server's settings are in `docker/home.env` and those of the copy container in
  `docker/copy.env` (templates with names and no values are in the repository). Neither is in git, only compose reads them,
  and each container gets only its own. The setup token (`FERRET_SETUP_TOKEN`) is needed only until the first account
  exists; registration closes after it.
* **The rehearsal.** `scripts/ferret-home.sh drill` runs the same template as a throwaway stack with test data and a test
  target on a build machine: an account and an item, a backup, the encrypted copy, a wrong host key refused, decryption
  with a test key, a restore into a fresh instance, a sign-in again. It removes everything it made, also after a failure.
  Rehearse a restore like that, never on the stack for real data.

## Migrations and rolling back a deploy

Every change to the SQL schema (Ferret's and the kit's), the browser's stored records, the backup set, the export file
and the setup text of the sheet comes with a migration or a read path for the old form, and a test that starts from the
old form. The server migrates its database when it starts.

* **A server build that is older than its database refuses to open it** (it names the newer migration and changes
  nothing). So a deploy that migrated cannot be rolled back by starting the old image on the same data.
* **The way back** is the copy of the database that the server writes to `/data/backups` before it applies a migration,
  or a backup set from before the deploy, restored with `ferret backup restore` (or a bump after putting the copy back by
  hand). **What was written after the deploy is lost**, and so is every change of master password or recovery key made
  since. Every session, every pending sign-in code and every device token ends, so everyone signs in again (each device with the
  master password); devices will see the restore and
  offer the older state, and the unlock methods may be older than the ones a device has seen (the vault explains the way out).
  **A rollback to a build older than this change** (0.4.x or earlier) runs a bump that does not end sessions and codes: the old
  image only raises the epoch. After such a rollback end the sessions by hand, or bump again once you are back on a newer build.
* **Before a deploy that migrates**, make a set ("Take a backup now", or `backup create` on a stopped server) and check
  that it is listed.

## Devices and tokens

A client that is not the web vault, such as the browser extension, signs in as a *device*: it makes its own key, signs in
with the master password, and gets an access token and a refresh token that only that key can use. Each request carries a
proof of the key (DPoP, RFC 9449). The web vault is not a device: it keeps its cookie session. The design is in
`docs/design/phase-1-security-design.md` (§ 7.6 and § 8.2).

* **Lifetimes.** An access token lives 15 minutes. A refresh token is used once and replaced by the next one at every
  renewal; it lives 30 days without use, and a device signs in again with the master password 90 days after its sign-in
  at the latest. A renewal whose answer was lost may be sent again for 60 seconds and gets the same new token. After that,
  or with another key, using an old refresh token revokes the device (`token_reused`).
* **The quota.** An account has at most 20 live devices with tokens; the 21st sign-in is refused (`quota_exceeded`).
  Browsers do not count.
* **The list.** The Devices page of the web vault (in the account menu) shows the devices with tokens and the browsers
  that have a live session: name, platform and last seen. From it you can revoke one device (which also ends any browser
  session that carries the same device id), revoke every device and every other session (it asks for the master password
  again), or forget the devices that were not seen for 7 days, which frees places in the quota. The admin pages do not
  list devices.
* **Revoking** makes the tokens of a device invalid at once and closes its event streams. The device is answered
  `device_revoked` and the user signs in again. The server keeps the hashes of those tokens for 30 days (invalid, only
  there so that an old token is recognised), then deletes them and, after that, the device's row. A job that runs every 10
  minutes also revokes a device that has no live refresh token left, deletes expired access tokens, and deletes used
  refresh tokens 30 days after their use.
* **What signs every device out at once:** a change of master password, a recovery, a redeemed sign-in code, "revoke all
  devices", "Disable" and "Sign out everywhere" on the Users page, and a restore or a bump of the restore epoch (above).
* **What a restart does.** The cache of used proof identifiers and the successors held for the 60 seconds of grace live in
  memory only. A restart empties them: a device whose renewal answer was lost and that retries after the restart signs in
  again with the master password. Nothing else is lost.
* **Only hashes.** The database holds a hash of each token, never a token. A copy of the database or of a backup set holds
  no usable token, and a restore deletes every token row in any case.

### The proxy in front of a device client

* **Do not log `Authorization` or `DPoP`.** Remove both headers from the proxy's access log and from every log that the
  proxy writes (like the cookie headers), and pass both on to the server unchanged. A token alone is of no use without its
  key, but a log is not the place for either. The server never logs them.
* **Basic authentication in front of the hosts may stay.** The server looks at an `Authorization` header only when its scheme
  is `DPoP`; a `Basic` header that a proxy asks for, or that a browser repeats on requests to the same address, passes
  untouched, and the web vault works as before. A device client cannot answer a prompt of that kind (its own `Authorization`
  header is the token) and has no cookie, so a layer that asks for a sign-in on the vault address (Basic or a single
  sign-on) has to let the paths a device uses through: `/api/auth/opaque/*`, `/api/auth/token/*`, `/api/sync/*`,
  `/api/vault/unlock-methods`, `/api/vault/policy`, and since sharing `/api/sharing/*` and `/api/auth/challenge`. The web vault's own routes under the same paths then become reachable without that layer
  too; they still need Ferret's session, and the server's limits per address apply.
* **Add no CORS headers** and do not answer pre-flight requests: the server sends none, on purpose, and a page of another
  site must not be able to send a token request. A browser extension needs permission for the vault address in its own
  manifest instead.
* **Keep the clocks right (NTP) on the proxy host and on the server host.** A proof is accepted within 60 seconds of the
  server's clock. A device uses its own clock for its proofs until the server refuses one with `dpop_invalid`; only then
  does it take the `Date` header of that refusal, and it sends the request once more. A proxy that writes its own `Date`
  (nginx does) therefore gives the device the proxy's time at that moment. A small gap does no harm, and one resync
  repairs a device whose own clock is off, but if the proxy's clock and the server's differ by close to a minute (the
  60 second window), the resynced device is refused again and keeps failing with `dpop_invalid`. The server's clock is
  the one that counts; fix the proxy host to match.
* **The event stream** of a device ends when its access token expires (at most 15 minutes) and the device opens a new one,
  so a proxy timeout that is longer than the 25 seconds between its heartbeats is enough.

### Rolling back and the browser's database

The server's migration for devices (`0008`) is a migration like the others (above). The browser side has one more thing:
the vault page creates the IndexedDB store `device_keys` and raises the database version to 3 the first time a browser
opens a vault page of this build, whether or not that browser ever signs in as a device. **IndexedDB cannot be rolled
back.** A browser refuses to open a database at a version lower than the one it holds, so after a rollback to a build
that is older than this one the vault pages of that build cannot open the browser's local data until the site data of the
vault address is cleared in the browser, and clearing it removes the local cache, the changes that were not sent yet and
the remembered state of the server. So roll the server back only together with a restore, ask users to send their
changes first where you can, and tell them to clear the site data of the vault address afterwards.

Sharing (`0011`) does the same once more: the vault page of that version creates the store `shared` (what the
browser keeps of the items shared with the person) and raises the database version to 4. A rollback to a build before sharing therefore needs the
same clearing of the site data, and the database itself refuses an older server build as above. A rollback also drops
every share made since the copy was taken, and the restore that goes with it pauses the rest (above).

## The rule for unlocking with a PIN

A build with the cargo feature `quick-unlock` has an **Unlock** tab in the admin settings (`/settings/unlock`,
administrators only) and tells clients a PIN may be used. The rule has three settings: **Allow PIN** (the emergency
switch; off, every PIN is deleted on each device at its next contact with the server), **Allow PIN after restart** (on by
default; off, a PIN may be kept in memory only, and PINs already on disk are deleted at the next contact) and the
**shortest PIN**, 4 to 64 characters, 6 by default. The page says in words what the rule means: by default the extension
keeps a PIN encrypted on the user's own computer, and anyone with a copy of the browser profile can try every PIN of the
shortest length offline, so how long that takes on one powerful computer and on 100 is printed next to the form. A
stricter rule (a switch turned off, a longer minimum) is announced first and saved only when you confirm. Every change is
logged with the name of the administrator.

Clients read the rule from `GET /api/vault/policy` (a full session or a device token, `Cache-Control: no-store`, the same
answer for every account). A server without the route (404), or a build without `quick-unlock`, says "no PIN". The
table behind it, `ferret_unlock_policy`, has one row and is in every backup set; a restore brings the rule back with the
rest of the database, and a set from before the table gets the default rule when it is migrated. After a restore, open the
Unlock tab and check the rule: an emergency "Allow PIN" switched off after the set was made is undone by the restore.

The same answer has `passkeys.import`. It is `true` only in a build with the cargo feature `passkey-import` (the import of
passkeys from another password manager's file in the web vault): the release image has it, and a build without it (the
variant that proves the flag off, and the releases before the passkey provider) says `false`. The feature adds no route and
no table, and the release workflow requires an image whose `--build-info` says `features: passkey-import, quick-unlock`
and nothing else.

The same build has the routes that add and remove a passkey method (`POST /api/vault/unlock-methods` and
`DELETE /api/vault/unlock-methods/{id}`); a build without the feature does not mount them (`POST` on the path of the list is answered 405, a `DELETE` on a method 404), and `GET /api/vault/policy`
then says `prf.enabled: false`. An account holds at most 10 passkey methods. The server keeps the wrap, the credential
id, the PRF salt and the authenticator model (AAGUID) of each, in `ferret_unlock_methods`, which is in every backup set;
the name and the synced flag are only in the encrypted manifest. Each change writes one log line (that a passkey method
was added or removed, and how many the account has), and nothing that names it.

## Event streams behind a proxy

The change hints are a Server-Sent Events stream (`GET /api/sync/events`). The proxy must not buffer or compress it
into a block: the server sends `Cache-Control: no-store, no-transform` and `X-Accel-Buffering: no`. If a proxy
buffers anyway, the vault falls back to reading changes every five minutes, plus on focus, on unlock and after its own
writes, so nothing breaks; changes from other devices only arrive more slowly.

**Open files.** The server holds up to 1 024 streams at once (at most 2 for one device and 40 for one account, so it
takes 26 accounts to fill it). Each stream is an open connection, and every connection is an open file of the process,
next to the database, its journal and the listeners. Many container engines start a container with a soft limit of
1 024 open files, which the streams alone can use up; new connections then fail. The compose file of the stack for real
data (`docker/compose.ferret-home.yml`) gives the server 4096, and `scripts/ferret-home.sh config` refuses it without a
limit of at least that. For a compose file of your own:

```yaml
services:
  ferret-home-app:
    ulimits:
      nofile:
        soft: 4096
        hard: 4096
```

and for a server run by systemd without a container, `LimitNOFILE=4096` in the `[Service]` part of its unit. Check what
the running server got with `<compose> exec <service> cat /proc/1/limits` (the line "Max open files"; the entrypoint
hands process 1 over to the server), or `ulimit -n` in a shell of the same container.

## An import that outlives its session

An import runs in an *import window* on the server: one per vault, bound to the device that opened it, open for at most 30
minutes. If the session that opened it ends first (the master password was changed or the account was recovered in another browser, the user signed out, or the session
expired), the window stays open until it runs out, and another device that tries to import is told that an import is
open although none is running. The page says how long that can take: finish the import on the first device, or wait up to
30 minutes. Restarting the server clears every window. The same device that signs in again replaces its own window.

## Before real data goes in

Do these in order, on the test instance first, and write down the result of each:

1. The recovery key and an encrypted export have been tested on a new browser (the hand test in `docs/TESTING-M3.md`).
2. The automatic backup runs: a set is listed on the Backup page, the encrypted copy is on the target, you have opened it
   with your age key once, and **both** monitors have received a push and would alert you when the pushes stop.
3. The trust in the proxy for the stack for real data is checked (the forged `X-Forwarded-For` request above, and the rules
   about raw TCP resources and client access), and its access log holds neither an `Authorization` nor a `DPoP` header.
4. A restore has been rehearsed from the encrypted copy on the throwaway stack, and the freeze tests (the migrations, the
   stored formats) are green on the release you start.
5. The first start is with an explicit yes, from a released image, by digest.
6. The server may hold enough open files for its event streams: "Max open files" of the running server is 4096 or more
   ([event streams behind a proxy](#event-streams-behind-a-proxy)).
