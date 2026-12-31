# Changelog

All notable changes to `storage_ballast_helper` (`sbh`) are documented here.

Versions with published GitHub Release assets are marked **[release]**. Versions without that marker were tagged or referenced in commit messages but not published as GitHub Releases. `scripts/changelog_check.sh --all` audits the markers against GitHub, and `scripts/dsr_release.sh publish` refuses to publish a tag that has no section here. Commit links point to the canonical repository at `https://github.com/Dicklesworthstone/storage_ballast_helper`.

## Unreleased since v0.9.19

Compare: [`v0.9.19...HEAD`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.19...HEAD)

### Fixed

- **`sbh scan`, `sbh clean`, `sbh explain --why-not` and `sbh status --sacred` read
  a directory of any length to its end** (bd-cv0w). They stopped after 65,536
  entries of one directory and did not say so. The daemon does the same in each
  pass, but its next pass goes on from there, and a command has no next pass. On
  one workstation `/build/tmp` had 371,707 entries, so a scan never came to
  306,000 of them, and `explain --why-not` said of a finished build in it that it
  was a link, on another disk, or inside another build. Past 1,048,576 names in
  one directory a command looked at nothing in it. The daemon was not affected.
- **`sbh explain --why-not` looks only at the directory it is asked about**
  (bd-cv0w). It put every directory beside it on an exclusion list first and
  resolved the path of each. In the same `/build/tmp` that took 60 seconds for a
  wrong answer; the right one now takes 6.
- **`sbh emergency` names a directory that it did not get through** (bd-cv0w). It
  keeps the limit of 65,536 entries per directory, because its 60 seconds would
  otherwise go into one of them. The new `stop_reason` is `long_listing`, and the
  exit code is 4 unless the target is reached.

## v0.9.19 **[release]**

Compare: [`v0.9.18...v0.9.19`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.18...v0.9.19)

### Fixed

- **A temp folder that somebody gave a name no longer goes for that name**
  (bd-6rz6). `mktemp -d /tmp/review-1218.XXXXXXXX` makes one. Since v0.9.9 sbh
  deleted such a folder after a week without a write, unless a document or a
  patch lay at its top. On one server it deleted five that open tasks named as
  the place of their logs and tables. Copies existed, but not because of sbh. Of
  about 18,900 such folders idle for a week on 18 hosts, open tasks pointed to
  91. They now stay at any age and pressure. Build output in them goes as before.
  Expect more of them to collect: in five days they had given 2.4 GB of about
  4,600 GB. Delete them yourself when you are done with them.
- **A folder whose name starts with `tmp_` or `tmp-` waits a week as well**
  (bd-6rz6), like `tmp.AbC123xyz` and `.tmpAb12Cd`. One went after a day.
- **Compression leaves a file alone that holds nothing but single blocks**
  (bd-acfc). btrfs cannot store less than one block, so such a file never gets
  smaller. sbh took that into account only when another part of the file was
  compressed. On one workstation it read all of a sparse 480 MB recording twice
  in every pass and wrote its 25 blocks back as they were. Nothing was damaged,
  and each time the log said "compressed". The preview now says
  `only_single_block_extents`. In the count of files that a search left out,
  `nothing_left_to_compress` replaces `already_compressed_extents` and includes
  them.

## v0.9.18 **[release]**

Compare: [`v0.9.17...v0.9.18`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.17...v0.9.18)

### Fixed

- **`sbh scan --catalog` no longer calls a directory deletable that a deletion
  would refuse** (bd-x7ul). It named the pressure level from the score alone. On
  one workstation 13 of 60 directories drawn at random from the list held a
  database or a task list. sbh would have kept them, but somebody cleaning up by
  hand from the list would not. It now asks for markers, protected and excluded
  paths, and the content checks of the executor, and shows what keeps a
  directory. The `eligible` field of its JSON is gone: it only said that the idle
  age was reached. `allocated_bytes`, `size_complete` and `idle_secs` are `null`
  for a directory that it did not look into.
- **The same preview no longer promises cleanup on a disk that sbh does not
  measure** (bd-x7ul), such as a separate `/home` with none of its directories
  on it. It called catalog scans "enabled" there. It now asks the running daemon,
  and the new JSON field `scans` says whether they run, why not, or that no
  daemon is there to say so.
- **`sbh explain --why-not` knows the catalog** (bd-x7ul). It called these
  directories "unknown" and vetoed. It now gives the answer of the preview, says
  when a process uses the directory, and when catalog cleanup does not run on
  that disk. A directory that the score keeps is no longer reported as "refused
  by the deletion preflight: vetoed", and a real refusal says what it means.
- **A directory with a mount in it is kept whole on Linux** (bd-lus9). Removal
  never went through the mount, but it deleted the files beside it, then stopped
  there and reported a failure. In quarantine mode the directory was renamed with
  the mount in it. sbh now looks at the mount table before it touches anything
  and skips the directory with `mount_inside`.
- **A home or cache on a network or FUSE disk is left out of catalog cleanup**
  (bd-x7ul), also one behind a link or an automount point. sbh looked into it,
  and a server that is gone would have held up the search in all the other homes.
  A cache that such a home links back to a local disk is left out with it.
- **One process on a dead network or FUSE disk no longer stops all cleanup of
  the host** (bd-2x39). It was enough that it worked in a folder there or had a
  file open. sbh looks up every path that a process uses, and since v0.4.7 it
  asked that disk too and waited for good. `scan` and `explain` hung the same
  way, and the service could not be stopped. sbh now takes such a path as the
  kernel gives it. It still needs an answer from that disk for what may lead back
  to a local one: the cache, output folder and settings of a running build, and
  the name that a program gave its socket. A separate thread asks, sbh waits 5
  seconds for each answer, and without one it deletes nothing while that program
  runs. A Next.js server over there holds only the `.next` folders. sbh asks such
  a disk again after an hour. The same limit holds for the main repository of a
  Git worktree, for a quarantine that `sbh clean` has filled, and for the paths
  given to `scan`, `clean` and `emergency`. Ballast is no longer looked for in
  homes over there. Three limits remain. Neither the home of the account that runs
  sbh nor a folder in `scanner.root_paths` may be on a dead disk: the service and
  `status` still hang there. And whoever has asked a dead FUSE disk cannot exit
  before that disk is unmounted with `umount -f`: `scan` and `explain` print their
  result and then wait.
- **`scan`, `clean` and `emergency` name a path that they leave out beside JSON,
  too** (bd-2x39). A typo there gave the counts of the other paths without a word.
- **A program that was killed there no longer stops all cleanup either**
  (bd-2x39). When a program ends while one of its threads waits for a dead FUSE
  disk, that thread stays, and `/proc` shows nothing of the program any more. sbh
  took that for a process it could not inspect, and deleted nothing until the
  disk answered. The kernel has marked such a thread to die, and sbh now looks at
  that mark.
- **A home on such a disk no longer hangs the scanner** (bd-m5gu). Since v0.9.13
  it looks in every home, and behind every link in its program folders, for
  programs that run from a build. A separate thread now does that, too. As long
  as it gets no answer, sbh still deletes no directories, because any of them may
  hold such a program. The log and `explain` name the disk. Where systemd says
  that the disk of an automount point cannot be mounted, nothing is there.
- **The folders of a build in a container are looked for where they are**
  (bd-2x39). A volume with a name of its own in the container also has a path in
  the folder of the container's image, where nothing is. sbh took that one for
  the working directory and read the build's settings there.
- **An alert for a disk without a scan root says that its scan has nowhere to
  go** (bd-9who). The scan was dropped without a word. On two build servers
  `/dev/shm` was about 80 % full with no `scanner.root_paths` directory on it.
  `sbh status` says the same for a RAM disk under pressure.

## v0.9.17 **[release]**

Compare: [`v0.9.16...v0.9.17`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.16...v0.9.17)

### Fixed

- **A compression pass no longer keeps cleanup from scanning** (bd-bbsg). The
  pass was charged to the CPU budget that paces the scanner. On a busy
  workstation one used 171 CPU-seconds in five minutes, a third of them in the
  threads that read memory maps for it, and no scan started for seven minutes
  with the disk at Critical. The pass and those threads are now left out of the
  budget and have only the pass's own limits. The CPU counters in `state.json`
  and `metrics.prom` still include them; the share of the budget used does not.
- **Compression asks the kernel whether a file is in use** (bd-9jqe). It walked
  every process three times per file, and again every 5 seconds during a
  rewrite: with 31 files in one pass, about two thirds of five minutes. A write
  lease answers that for one file in microseconds. It also sees users in other
  containers and in the kernel, which the walk missed. The walk remains to name
  the process, and for filesystems without leases.
- **The log line of a compression pass names a file that was not compressed,
  and why** (bd-bbsg). It gave only their number. A file refused before the
  rewrite was recorded nowhere else.

## v0.9.16 **[release]**

Compare: [`v0.9.15...v0.9.16`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.15...v0.9.16)

### Fixed

- **Compression on btrfs no longer waits for a quiet disk** (bd-b0dj). It read
  and wrote in the idle I/O class, which the mq-deadline scheduler serves only
  while nothing else waits, or after ten seconds. On a busy workstation a pass
  needed 256 seconds for one file of 1 GB, and single flushes took up to 10.
  It now uses the lowest best-effort priority.
- **The search for files to compress asks a file's own size and age first**
  (bd-b0dj). It looked at every folder above every file before that, 64 link
  lookups each, and spent 36 CPU-seconds on 14,000 files, most of them too small.
- **Files that are already compressed no longer use up the search** (bd-b0dj).
  Every pass asked btrfs who shares each of their extents, 45 ms per 128 of
  them, and a few hundred finished files took its whole minute. A service with
  root rights now reads from the extent records that nothing raw is left.
- **A program that starts another one while sbh reads its memory map no longer
  counts as unreadable** (bd-659x). The map read empty although the process ran
  on, which ended a compression pass and held a deletion batch. sbh now opens
  the map again after a short wait and holds as before if no file shows up in it.
- **The daemon's compression no longer ends for good when its journal store is
  full** (bd-a63s). A pass over one folder writes one journal, the store holds
  4,096, and nothing ever left it: with one folder every 30 minutes the mode
  stopped after 85 days. A full store now gives up its oldest journals, only as
  many as it needs, and only of runs that ended with every rewritten file read
  back unchanged.
- **`--recover-journal` reads the journal of a stopped run** (bd-a63s). A pass
  stopped just before its first rewrite recorded the file as skipped, which the
  reader refused as malformed.

## v0.9.15 **[release]**

Compare: [`v0.9.14...v0.9.15`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.14...v0.9.15)

### Fixed

- **Build folders in temporary storage no longer go after 2 idle minutes at
  Orange and Red, but after 10** (bd-ldet). Critical keeps 2 minutes. In 7 days
  on 18 servers, 41 of 215 cargo target folders of 50 MB or more that went
  through this shortcut were rebuilt within half an hour, 19 of them within 200
  seconds. That is 19 %, against 5 % of those deleted without it.
- **The record of such a deletion shows the real idle time** (bd-ldet). It
  showed `scanner.min_file_age_minutes` instead, for example 1800 seconds even
  when the folder had been written to two minutes earlier. The summary now says
  when the shortcut applied.
- **The shortcut only shortens the wait** (bd-ldet). It also raised the score,
  which could tip the balance for a folder without clear signs of build output.
- **`scanner.min_file_age_minutes` is 30 by default, not 5** (bd-shbs). Outside
  the shortcut, the daemon, `sbh scan` and `sbh clean` leave alone what was
  written to within that time. `sbh emergency` reads no configuration and keeps
  its own `--min-age` of 5. A configuration that sets the key keeps its value: a
  line with 5 or 10 can be removed.

## v0.9.14 **[release]**

Compare: [`v0.9.13...v0.9.14`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.13...v0.9.14)

### Fixed

- **A folder the system does not let sbh read no longer passes for an empty
  one** (bd-2ehh). macOS hides external disks from a service without Full Disk
  Access, even one that runs as root. On one Mac sbh called such a disk "nothing
  to reclaim" for 26 days, until it was full. sbh now tries to list each
  configured folder. When it cannot, it logs that, sends a notification with the
  folder and what to do, and shows it in `sbh status` and `sbh doctor --system`.
  A folder that gives no answer for five minutes is reported the same way, such
  as one on a dead network disk.
  **On a Mac with folders on an external disk, run `sbh doctor --system` after
  the upgrade.** `sbh doctor --pal` only tells what the terminal may read.
- **One folder that never answers no longer stops the cleanup of all others**
  (bd-ntbv). A dead network disk holds a program that reads it for good, and so
  does macOS while a permission question is open on the screen. The scan then
  hung, and nothing was deleted on any disk until sbh was restarted. sbh now
  leaves such a folder out after five minutes, replaces the threads that hang in
  it and carries on with the rest. When the folder answers, it is scanned again.
- **A scan no longer touches other disks below a watched folder** (bd-ntbv),
  unless `scanner.cross_devices` is on. It used to look at them before it turned
  back, so a dead one hung it as well. The first, quick look for build output
  even went into them. On Linux, sbh no longer watches them for changes either
  (bd-rqrv).
- **Commands no longer hang while some mounted disk is dead** (bd-edku). `sbh
  scan`, `clean`, `status`, `doctor` and `config validate` asked every mounted
  disk, wherever it was, and printed nothing until all had answered. `scan` and
  `clean` now ask only the disks they work on. `protect --list`, `status
  --sacred` and `explain --why-not` look on another disk below a watched folder
  only with `scanner.cross_devices`, as scans do. `status` no longer asks network
  and FUSE disks, except where a watched folder lies on one. It names those it
  did not ask, in the JSON output as `pressure.not_asked`. A dead disk also no
  longer ends the daemon's reports about the largest folders.
- **Protecting a dead disk no longer stops all cleaning** (bd-ihu7). With
  `/mnt/share/*` in `scanner.protected_paths`, every scan asked that disk
  whether it is a link, and hung if it was dead. The kernel knows the answer. A
  protected or excluded folder further down on a dead disk still stops all
  cleaning: it could be a link, and then nobody knows what it protects. After
  five minutes sbh now names it in the log, in a notification, in `sbh status`
  and in `sbh doctor --system`.
- **Saving the scan state no longer syncs every folder up to `/`** (bd-75kq).
  After each save sbh made the state folder and all folders above it safe
  against a crash, although only the state folder had changed. On a server with
  an overloaded disk the scanner waited 2.6 s in 45 s for that alone. The
  folders above are now synced only when sbh has just created one.
- **An almost full RAM disk gets the scan its state asks for** (bd-4q94). When
  sbh rated a folder worse than at its last scan, it ended all pauses between
  scans there, then often had to put off the new scan itself. The short scans
  that file changes start went first, every 20 s instead of every 90 s, and the
  urgent one never had its turn: on one server 481 short scans in 12 hours and
  no urgent one. The pauses now end only when the urgent scan starts.
- **Tight memory no longer switches the full scan off for hours while the disk is
  full** (bd-pkyw). With memory at Warn and the disk at Red or Critical, sbh only
  took quick looks, without a time limit. On one server 753 of them found one
  folder in all, and up to 2.7 hours passed between two full scans. Folders on a
  disk at Orange or worse now get a full scan 30 minutes after their last one, at
  the slow pace used while memory is tight. With memory at Critical nothing
  changes, and neither do the rules for what may be deleted.
- **Parts of rch's shared build folders are no longer deleted while they are in
  use** (bd-gut4). On a full disk such a folder may go after 60 minutes without
  a build, but the `debug` and `release` folders in it went after as little as
  10, since v0.9.0. On ten build servers that was 465 folders and 145 GB in a
  week, and more than half of them were built again, only to be deleted again.
  They now wait until the whole folder has been idle that long, and longer after
  each time sbh has deleted them.

## v0.9.13 **[release]**

Compare: [`v0.9.12...v0.9.13`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.12...v0.9.13)

### Fixed

- **The installer now brings the full agent skill** (bd-7nde). It has always
  asked the release for `skill.tar.gz`, and no release had that file, so everyone
  got a short built-in text. Releases now contain the skill with a checksum, and
  the installer checks it before unpacking.
- **What the skill says is right again** (bd-7nde). sbh refused its config
  template. On a full disk it advised `rm -rf /tmp/cargo-*`, which also removes
  builds that are running. Many defaults were those of an old version, and
  its check script stopped at the first finding. The defaults and tables are now
  compared with the program in the tests.
- **Scans no longer stop while memory is tight** (bd-kun0). Tight memory halves
  the daemon's CPU budget. On a host with thousands of processes, watching alone
  needs more than that, so no scan ever got its turn: 78 minutes on one server,
  with the disk at Red. At Orange or worse, a scan now starts 15 minutes after
  the last one all the same, with at most 60 CPU-seconds.
- **What `sbh clean` sets aside in a folder sbh does not watch no longer stays
  there for good** (bd-z1a5). The space was meant to come back after 24 hours, or
  sooner on a full disk, but the daemon only looked in the folders it watches.
  On one server 10 GB stayed occupied that way. The daemon now empties those
  too. Where it cannot, `sbh clean` says so and why. `sbh undo --list` and
  `sbh status` show such entries. **Entries from earlier versions stay**, because
  nothing marks them as made by `sbh clean`; `sbh emergency PATH` frees them after
  a confirmation.
- **A build stays when an installed program runs from it** (bd-m5gu). With
  `ln -s ~/tool/target/release/tool ~/.local/bin/tool` nothing opens the program
  between two runs, so its build looked idle. Deleting it would leave a dead link.
  The same goes for a program that a systemd unit, a launchd job or a cron job
  starts straight from a build.

## v0.9.12 **[release]**

Compare: [`v0.9.7...v0.9.12`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.7...v0.9.12)

This is the first published version since v0.9.7, so it also brings everything
listed under v0.9.11, v0.9.10, v0.9.9 and v0.9.8. **Read "Before upgrading" under
v0.9.9 first, and what v0.9.10 says about finished Next.js builds.**

### Changed

- **"Disk full in 20 minutes" is no longer sent unless you ask for it**
  (bd-hosd). On eight servers there were 648 such notices in one day and three
  disks that filled up, one of them without a notice. Alerts that `/tmp`,
  `/data/tmp` or `/dev/shm` still has room but will be full soon use the same
  kind of estimate and stop with them. `forecasts = true` under
  `[notifications]` brings both back. sbh still acts on its forecasts,
  `sbh status` shows them, and it still tells you when free space falls below a
  threshold. The estimate itself is no better than before.
- **Changing files make sbh search less often while it finds nothing**
  (bd-ira0). At Green and Yellow a change started a search every 90 seconds, and
  a new folder directly in `/tmp` made that a search of all of `/tmp`. Nothing
  that just changed may be deleted there for the next 12 hours, though. On one
  server these searches took 88% of the scanning time. The pause now doubles up
  to 12 minutes as long as they find nothing. A search that was cut short still
  goes on after 90 seconds, and Orange and above are as before.
- **An alert that stays the same is repeated less and less often** (bd-8k8v). A
  full disk that sbh may not clean was logged and sent every 15 minutes, for
  weeks. `/tmp` or `/data/tmp` close to its limit was logged each time free space
  crossed it, on one server 160 times in two days. The first repeat still comes
  after 15 minutes, then the pause doubles up to a day. A place that is fine for
  less than 15 minutes has not recovered. New and worse alerts still come at once.
  Of 5,614 such lines on 18 servers in two days, 1,073 would be left.

### Fixed

- **Folders that Rust programs name `.tmpXXXXXX` are no longer deleted after
  half an hour** (bd-wrhq). When space was short, sbh took them for their name
  alone. A long test can go that long without a write. In two and a half days
  23,000 went on 18 servers, most of them less than a day old, for 0.5% of the
  space sbh freed. They now wait a week without a write, like folders from
  `mktemp -d` since v0.9.9, and stay while a report or a patch lies in them. With
  build output in them they go as before. `.cache` means a folder of just that
  name now: `.cache-run-complete.staging-conflict-fixture` was a test's data.
- **A failed `rch` call no longer looks like "0 trees" in the system journal.**
  The reason was only in sbh's own log.
- **The daemon no longer uses more and more memory on big servers** (bd-hdmt).
  It remembered every source folder it had walked past. On one server that made
  319,310 entries and 647 MB, and above 512 MB the daemon looks at the disks only
  once a minute. Above 100,000 entries it now forgets the folders that must stay
  and touch nothing it has ever considered for deletion. Around everything it has
  considered it still knows each folder that must stay.
- **What sbh knows about scanned folders is saved again on big servers**
  (bd-nbmv). Above 100,000 entries every save failed, on four servers for 60
  hours, and a restart began with old knowledge. The saved file now leaves out the
  same folders at any size. On that server 4,937 of 87,294 entries stay.
- **An estimated size in the space report no longer adds a file once for each of
  its names** (bd-xhhm). It added the whole file for every hard link it met. On
  one server 0.7 GB with 39 names each made a folder of 4.2 GB look like 31, and
  a build area of 72 GB like 250. Names outside the folder take their share of
  the file with them, so a package store linked into nine projects is estimated
  at a tenth. Folders the report measures in full were right before.
- **The daemon says why it keeps no copy of its log in memory.** When its disk
  came under pressure it logged "not mirroring: … observation pending" and
  nothing after that, also where the reason was a full swap. The reason now
  follows as soon as it is known.
- **sbh reads rch's answer as soon as it arrives.** It used to wait 20 ms each
  time it had emptied the pipe. On a Mac whose pipe memory is used up a pipe
  holds 512 bytes, so rch got 25 KB a second through, and a long answer ended in
  a timeout.
- **`sbh undo` no longer fails over a quarantine folder on another disk**
  (bd-a1fo). It searched every parent folder up to `/`. If root kept a
  quarantine there, an ordinary user's `undo` ended with "quarantine search
  incomplete", even with `--root` on a different disk. Quarantining never
  crosses disks, so the search now stops where another filesystem begins, as in
  `emergency`.
- **The log gives the reasons when a cleanup keeps some of its files**
  (bd-d4tm). It did so only when all of them were kept. If at least one was
  deleted, the log had a number of skipped files and no reason.
- **The notice about sbh's own CPU use is sent only when it is over its budget**
  (bd-n9d7). One scan a minute that used up its allowance for a moment was
  enough. On 19 servers 51 of 89 such notices named a usage below the budget. Now
  sbh must have used clearly more than the budget over the last five minutes: by
  more than the burst it may always spend and five CPU-seconds on top. The notice
  gives the averages of that time, in its JSON as `used_pct` and `budget_pct`
  (before: `used_pct_1m` and `pct`). `sbh status` no longer counts "minutes over",
  and `state.json` has no `over_budget_minutes`.
- **sbh charges its CPU time at the budget in force when it was used.** With long
  ticks a budget lowered at the end counted for the whole tick, and one failed
  reading was followed by the CPU time of the daemon's whole life.
- **A full ZFS dataset no longer looks unattended when sbh cleans its pool**
  (bd-t9gn). "Nothing sbh can reclaim there" came with the advice to add a root,
  although sbh already had roots in other datasets of the same pool, whose free
  space they share. The notice now names those roots and says when that does not
  help: if a ZFS quota or reservation is in the way.
- **Notices for `/tmp`, `/data/tmp` and `/dev/shm` say what they mean**
  (bd-uxq5). "Pressure Green -> Red on /tmp (87.4% free)" stood for a RAM disk
  that would be full in 17 minutes. Now it reads "Space in /tmp: 87.4% free, full
  in 17 min at 26 MiB/s". There is none if the notices for the disk itself have
  just said as much, both how little is left and how soon it is full: on 14
  servers that was so for 51 of 66. In JSON the type is `special_location_alert`
  instead of `pressure_changed`.
- **The JSON of "nothing sbh can reclaim there" has the key `level` only once.**
  Strict readers refuse a line with two. The pressure of the full disk is now
  called `pressure`.
- **The emergency notice says "disk or swap=Critical"**, not "disk=Critical". On
  two build servers only the swap was full.
- **Small cleanups are given in MB.** "Cleaned 20 items on various (up to 0.0 GB
  freed, estimated)" said neither how much nor where.
- **The search for idle Cargo targets looks up the excluded paths once per turn**
  (bd-w4lk). It did so again for each folder it visited and for each of that
  folder's parents. On a Mac with 13 excluded paths that was 73% of its file
  system calls, and no search of the agents' scratch folder ended in three hours.
- **The same search no longer stops early when a folder disappears under it**
  (bd-w4lk). It then dropped every folder still waiting, reported a complete
  search and began again at the start, so folders late in the order could wait
  for days. On that Mac searches ended after 40 minutes where a full one takes
  about five hours, and 126 idle targets, 72 GB, waited on a disk with less
  than 1% free.
- **`sbh emergency` without root says why it deleted nothing** (bd-f0yl). Only
  root can see whether a process of another user needs a folder, so for other
  users sbh keeps every large one. The report hid that: "no cleanup candidates
  found", on a disk with 2% free, where root found and deleted the same folder.
  `clean` said nothing at all. `emergency` and `clean` now end with the reason
  and with what to run as root, in JSON as `advice`; `scan` does for source
  projects, and with `--explain` for the rest. For `clean` and `scan` that is a
  preview, since root uses its own configuration and home directory and may not
  protect the same paths. What gets deleted and the exit code have not changed.
  `sbh check` names the command for root as well.
- **Reserve files of an early version no longer keep the real reserve from being
  built** (bd-um89). The first versions kept no lock file, and sbh deletes no
  reserve without one. It still counted such files as reserve, so every release
  of them failed, and while they were there it built no other. On one server
  three files of 1 MB stood in the way of 10 GB, and under pressure sbh tried
  them about every second: 347,643 failures in two days, each logged twice. They
  no longer count, and sbh leaves them alone. `sbh ballast status` and the log at
  the start name their folder, so you can remove them by hand.
- **Empty lock files in the quarantine no longer switch off its size limit**
  (bd-73b6). A quarantined `debug` folder makes its entry look like a Cargo
  target, and another program had put Cargo's three lock files there. sbh deleted
  the build after a day, took the locks for content it could not account for, and
  from then on kept to no limit for that quarantine. It logged that about once a
  minute on two servers.
- **The skill that `install.sh` installs named a target that sbh refuses.**
  `--target-free` takes a percentage, not `50G`. To free the space at once,
  `clean` also needs `--no-quarantine`.
- **On a Mac sbh notices by itself when memory is no longer short** (bd-mw7n). It
  waited for macOS to say so, and in 2 of 31 cases on one Mac it never learned of
  it. sbh then worked with a quarter of its CPU time until its next start, once
  for more than 19 hours on a nearly full disk. Now it also asks every five
  seconds.

## v0.9.11

Compare: [`v0.9.10...v0.9.11`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.10...v0.9.11)

Tagged, not published. Its fixes are published with v0.9.12.

### Fixed

- **The space report gives large folders about their real size** (bd-h2mh). On
  full disks it put its largest folders at a tenth to a half of what they hold,
  and so could name the wrong one first. It now reads for up to a minute instead
  of ten seconds and hands what the small folders leave over to the large ones.
  One it still cannot finish is sized from a random part of each of its levels
  instead of single random paths down, which missed what lies in a few deep
  folders or counted it many times over.
- **A host with several full disks gets a report for each** (bd-h2mh). Two
  reports due at once took the same turn, and the second came out empty: on a
  build server with eight mounts, about three in four. They now wait for each
  other. A folder that is a mount only inside sbh's own sandbox gets no report
  of its own, because the one on `/` covers it.
- **Cargo's download stores stay for a week after cargo last used them**
  (bd-3vib). A build only reads a filled store, so its age said nothing about its
  use: from Orange on, one in daily use went 30 minutes after its last download
  and came straight back, on one build server 17 times. sbh now goes by the note
  cargo keeps of its last use, and leaves a store under 1 MiB alone.
- **`node_modules`, `dist` and `build` stay while something works in their
  project** (bd-7ou5). A running server loads files from there when it first needs
  them and shows no use of them in between, so from Orange on sbh deleted them
  under it. In two weeks 58 such folders on five hosts were put back within half an
  hour while a process used the project. v0.9.10 has this rule for `.next` only.
- **An install that is only hard links stays, however large it looks** (bd-psam).
  bun and pnpm link a `node_modules` into their own cache, so deleting it frees
  nothing and breaks the checkout. sbh kept such a folder only up to 4,096
  entries. One of 93,882 and 1.3 GB by `du` took a minute to delete and freed
  45 KB.

## v0.9.10

Compare: [`v0.9.9...v0.9.10`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.9...v0.9.10)

Tagged, not published. Its fixes are published with v0.9.12.

### Fixed

- **What a sandbox or container uses is no longer deleted under it** (bd-huh7). A
  program with mounts of its own sees a folder under another path, and `/proc`
  shows only that one. So sbh thought nobody used the folder: in every version
  until now it could delete a build, a working folder or an open file while a
  sandboxed program was using it. sbh now reads each program's mount table and
  finds out what the folder is called on the host.
- **Finished Next.js builds are deleted at last** (bd-huis). `next build` writes a
  `package.json` and a `required-server-files.js` into every `.next`, and sbh took
  both for source code. So it deleted only builds that had failed half-way, and
  kept every finished one forever: 78 GB on six hosts. A `.next` now goes, at every
  pressure level, if nothing in it was written for 12 hours, nothing came or went
  in the project folder either, and an `app` or `pages` folder is there to build it
  from. It stays while a process works in the project folder, or while a Next.js
  server runs whose site sbh cannot tell. **Run `next build` again before you start
  a site that has been down for longer than that, and before you point a web
  server at the files in `.next`: sbh cannot see that they are served.**
- **`dist` and `build` stay when nothing could build them again** (bd-cqku). In an
  unpacked npm package `dist` is the code itself. sbh took it for build output,
  because the package has a `package.json` with a build script. It now needs
  something beside `dist` that is not just manifest, licence, readme or lockfile.
  One under 1 MiB stays too.
- **A compiler that was only asked for its version no longer stops all deletions**
  (bd-3jsw). With `build.build-dir = "{workspace-root}/..."` in Cargo's config, sbh
  has to find out where each running compiler writes, and deletes nothing while it
  cannot. It failed for every `rustc` started by its full path, which is how Cargo
  and rustup start it, and for `rustc -vV`, which writes nowhere.
- **macOS: a process that works in a folder keeps it, up to the moment of
  deletion.** The last check looked at open files only. The scan before it did look
  at working folders, but not for build output under 100 MiB.
- **The log names what keeps a candidate.** `not dispatched: N candidate(s) inside
  or around a path this host must keep` sounded like a protected path. Mostly it is
  a folder with source code in it, which the line now names.

## v0.9.9

Compare: [`v0.9.8...v0.9.9`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.8...v0.9.9)

Tagged, not published. v0.9.8 was held back for the first fix below, and this one
for the first fix of v0.9.10.

**Before upgrading:** if `/` is under pressure and `scanner.root_paths` has
nothing on its disk, sbh now cleans old caches there also under its own systemd
unit, where v0.9.7 tried and could not: from Orange `/var/tmp/*` idle for 7 days,
and from Red also any `~/.cache/*` idle for 14 days. The default roots `/tmp` and
`/var/tmp` are normally on that disk, and then nothing changes. Idle means not
written, and not read where the mount records that. A `noatime` mount does not,
and macOS hardly does, so a cache that is only read counts as idle there. `sbh
scan --catalog /` says whether the cleanup would run on your host and lists each
directory with its level. `sbh protect` keeps one, and
`scanner.catalog_roots_on_pressured_device = false` turns the cleanup off.

### Fixed

- **Catalog cleanup stays off a disk that has a scan root, also under sbh's own
  systemd unit** (bd-ngu8). It is meant for a full disk on which
  `scanner.root_paths` has nothing. sbh compared mounts to decide that, and
  `ProtectSystem=strict` gives every writable path a mount of its own, so no root
  was ever "on" `/`. v0.9.7 could not act on the mistake. v0.9.8 could: on
  vmi1227854, where `/var/tmp` is a scan root, it deleted 175 idle test
  directories there within minutes. sbh now compares disks. It also no longer
  reports such a `/` as unprotected; `idle_reason` says
  `scanned_through_another_mount`.
- **A scan now deletes what it has found** (bd-brq6). sbh deletes a folder only
  if the scan saw everything in it. One unseen place anywhere could hold back
  every folder the scan had found, and nothing in the log said so. It took one of
  these: a file came or went in the scan root meanwhile, the scan ran out of
  time, a folder had more than 65,536 entries, more than 16,384 folders lay below
  `scanner.max_depth`, another disk was mounted below a scan root, or another
  user had a FUSE mount in `/tmp`. The first one also ended the scan of that root
  on the spot, and on four busy hosts it happens in `/tmp` or `/data/tmp` about
  once a second. sbh's own systemd unit was enough too. An empty subfolder
  remembered from an earlier scan kept its parent for up to six hours. Now only
  the folders around the unseen place wait, and one log line per scan
  (`held back N deletable folder(s)`) says why and names one. A folder that goes
  on below `scanner.max_depth` was never deleted at all: on one host 1,659
  finished test folders, 18 GiB, lay exactly at that limit. The scan after the
  one that found such a folder now reads it to the end; what it meets down there
  can keep the folder, and is not deleted by itself. **Expect more cleanup than
  before**: over one day on 18 hosts, 62 to 98 % of the scans that had found
  something deleted nothing.
- **Temp folders in use, and reports in them, are no longer deleted for their
  name** (bd-jja6). Since v0.6.19 sbh treats a folder that `mktemp -d` named,
  such as `/tmp/review.Xy9kLmNo`, as scratch. From Orange on it could delete one
  after 30 idle minutes, with a report or a patch in it too. Agents work in such
  folders: the task lists on four hosts cite 42 deleted ones, and of the 36
  checked, 18 had been idle for less than an hour. Such a folder now goes only
  after a week without a write anywhere in it, at every pressure level, and
  never with a document or a patch directly in it. Build output still goes as
  before. **Such folders take up more space than before**: in the logs of 12
  hosts, up to 63 GB of them were deleted within a week on one host.
- **Only a project's own install of `node_modules` is deleted** (bd-gb55). sbh took
  every `node_modules` in a temp tree, or beside a `package.json`, for one.
  - Tests and comparisons bring their own, a few small files that no install
    gives back: on one host sbh deleted 5,545 `node_modules` within a month,
    0.8 GB in all, most of them in agents' working folders and test folders.
    Now one goes only when npm, yarn, pnpm, bun or deno left its files in it
    (`.bin`, `.package-lock.json`, `.modules.yaml` and so on).
  - bun, pnpm and yarn keep the programs you install in a `global` folder with a
    `package.json`. With a home directory in `scanner.root_paths` sbh deleted
    them: check that the commands in `~/.bun/bin` still work, and install them
    again if not.
  - One inside an installed or cached package is part of that package.
  - One under 1 MiB stays. It usually holds a workspace package's links into the
    shared install, and without it the checkout no longer builds. On 19 hosts
    sbh deleted 17,600 of them, which freed 0.5 GB in all; the 750 larger ones
    freed 675 GB.
- **A `.fsqlite` file counts as a database** (bd-s07w), like `*.sqlite` and
  `*.db`: a folder with one near its top is never deleted.
- **One bad look at the open files no longer cancels a batch** (bd-pfh7). A
  process that started or ended during the look made it incomplete, and then sbh
  deleted nothing from that batch: 10 of 1,365 batches on the fleet. It now looks
  up to three times before it gives up.
- **An empty `.git` folder no longer stops cleanup below it** (bd-o79d). sbh asks
  git about every `.git` above a candidate and keeps the candidate when git
  cannot answer. An empty one makes git fail, so a single empty `.git` in a temp
  root kept everything in it. On ts2 that stopped all cleanup of `/build/tmp` for
  seven days, on csd of `/tmp` and `/data/ssd/tmp`. The log showed it only as
  `refused at execution (contains_git=N)`. Until you have this version, `rmdir`
  the folder; it only succeeds on an empty one.
- **A config reload takes effect on a throttled daemon** (bd-a92q). A slow host
  can throttle the daemon to one tick a minute. A finished reload counted only
  within 60 seconds of its start, so each one expired and began again. On trj a
  reload waited 58 minutes. Looking for new volumes had the same fault. Until
  you have this version, `systemctl restart sbh` applies a change at once.
- **The space report finds the largest directory among thousands** (bd-e7pw). It
  looked at the first 128 directories the filesystem listed and no others. On ts2
  `/tmp` held 4,354 of them; the report named one of 0.1 GiB as the largest while
  another held 13.9 GiB. `/build/tmp` there held 339,220. It now lists every
  name, looks briefly at as many directories as time allows, a few of each
  family of generated names and short names first, looks longer at those too
  large for that, and measures the ones that look largest. On both it now names
  the largest one first. The sizes stay rough there, mostly too low.
- **A Yellow disk with constant file changes rebuilds its ballast** (bd-0ggy).
  Each scan that a file change started, and that found nothing, postponed the
  pressure-driven scan and lengthened its wait. Only that scan can declare a disk
  done, and the ballast is rebuilt after that. With a change every 90 seconds it
  never came. It now waits only for its own last empty scan. Disks with a single
  scan root were affected.
- **sbh says why its control socket is off** (bd-di6w). When the service moves to
  another user, the socket's lock file still belongs to the old one, and the
  daemon refuses it. The log, `sbh daemon ping` and `sbh doctor --service` now
  name the file, both users and the command that fixes it.
- **The log says when a dispatched candidate is kept after all** (bd-pqw8). A
  directory inside or around a path the host must keep was logged as
  `verdict=dispatch` and then dropped without a word, 334 times in eight hours on
  one host.
- **Release binaries no longer call themselves `-dirty`** (bd-pqw8). dsr builds
  from a copy without `.beads`, and the build counted that as a local change.
- **A release without the dashboard cockpit is refused.** Packaging now stops at
  a binary built without the `tui` feature. dsr's config on one build host lacked
  it, as in v0.7.9, and would have shipped v0.9.8 that way.

## v0.9.8

Compare: [`v0.9.7...v0.9.8`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.7...v0.9.8)

Tagged, never published. Its catalog cleanup also ran on `/` where a scan root
was already on that disk (bd-ngu8, fixed in the next version).

Mostly scanner fixes since v0.9.7. The pre-scan takes turns between folders and
repeats fewer checks, so one wide folder no longer keeps it from the rest of a
root. Catalog cleanup of `/` works under sbh's systemd unit, and reads a whole
cache before it deletes it.

### Added

- **`sbh doctor --system` warns about a btrfs volume that is about to stall**
  (bd-qwsc). With `dynamic_reclaim` on and under 10 GiB unallocated, the kernel
  keeps moving nearly full chunks and every save waits for them, while `df` still
  shows plenty of free space. One commit on ts2 took 280 s that way. The check
  reports unallocated space and commit times, and names the settings to change.

### Changed

- **`sbh scan --catalog` says what would be deleted, and when.** It listed
  directories as "eligible" once they were idle long enough and left the rest to
  the reader. It now scores each one as the daemon does and names the mildest
  pressure level that deletes it, or why it is kept. JSON output has
  `deleted_from_level` and `kept_because`.

### Fixed

- **Catalog cleanup of `/` runs under sbh's systemd unit** (bd-5ktk). The unit
  makes `/` read-only and shows `/home` and `/var/tmp` as separate writable
  mounts. Since v0.7.16 a cleanup needed one writable mount holding both, so a
  pressured `/` with no scan root was reported as reclaiming while nothing was
  scanned. Each cache directory is now cleaned through its own writable mount,
  which must show the pressured filesystem and is checked again before each
  deletion. Two smaller faults hid behind this one: the daemon dropped the scan
  when its lookups of those directories were older than 10 s, and scan pacing
  could drop an accepted scan and still use up its 15-minute turn.
- **Catalog cleanup reads a whole cache before it deletes it** (bd-5ktk). It
  judged a cache by a sample of at most 50,000 entries and five levels, so one in
  daily use below that counted as idle. All of it is now read right before the
  deletion, and one newer file keeps it, as does one copied in with an old date.
  A cache that takes longer than two minutes to read is kept, and a batch that
  has spent two minutes on such reads leaves its other caches for the next pass.
  `sbh scan --catalog` reads each cache whole too. The
  ordinary pre-scan and the candidate index no longer pick folders inside such a
  cache: they went by the scanner's minimum age, not by the cache's own.
- **A cache that is still being read is kept, where the mount records reads**
  (bd-p1ht). Model weights and downloaded browsers are read every day and never
  written, so they counted as idle after 14 days. A file read within the minimum
  idle age now keeps its cache. `sbh scan --catalog` says when a mount does not
  record reads; `sbh protect` is the only way to keep such a cache there.
- **Catalog cleanup leaves the `/var/tmp` of a service alone** (bd-5ktk). systemd
  gives a service with `PrivateTmp=` its own `/var/tmp/systemd-private-*`. It stays
  empty and unchanged while the service writes nothing there, so it looked
  abandoned. `sbh scan --catalog /` on trj listed ten that were in use.
- **One wide folder no longer keeps the pre-scan from everything after it**
  (bd-vnv2). The priority pre-scan works through a root's folders by name and
  finished each before the next. On ts2 a folder of 56,130 run directories took
  every pass for five hours, and the rest of `/data/tmp` waited. A folder now
  gets a quarter of the phase, then waits while the others are looked at. The
  next sweep, or the next daemon, resumes inside it. The checkpoint has a new
  version for this; older ones still load.
- **A pressure pass spends less CPU on each folder** (bd-vnv2). It repeated the
  whole mount and root check, resolved every excluded path, and opened the parent
  and the folder to rule out a compiler cache, for every folder it met. The mount
  check is now renewed once a second and covers a folder's children with one
  lookup each, exclusions are resolved once per pass, and the first name in a
  folder rules out a compiler cache. Plain files are no longer listed at all.
  Checks before deletion are unchanged.
- **Build directories directly under a scan root are deleted even when the
  pre-scan never reaches them** (bd-u87g). The walk does not open such a
  directory, so it may go only after the pre-scan has looked inside it in the
  same pass. The walk dropped the others without a word. On hz4 most pre-scans
  got through one folder, so 10 GB of idle build output in `/data/tmp` stayed for
  hours at Red. The next pass now looks inside the folders the walk had to hold,
  largest first, between its pre-scan and its walk. The log says how many are
  waiting. What is checked before a deletion has not changed.
- **A daemon that is waiting no longer checks the mount for scans it skips**
  (bd-du48). Under pressure the monitor asks for a scan on every tick, and a
  cooldown or the CPU budget holds most of them back. The scanner proved the
  mount first and decided afterwards. It now decides first, and the check runs
  right before a pass starts.
- **Hosts with thousands of protected folders no longer re-check all of them on
  every sweep** (bd-5d7d). The daemon remembers why a folder is protected, up to
  4,096 folders, and dropped the oldest entry when full. trj has about 5,700, so
  each entry was dropped just before it was needed: some 32,000 folder trees a
  day were walked again. The limit is now 16,384, and a full cache keeps what it
  has. A folder is also logged again only when the reason changes. That one
  message was 80% of trj's journal.
- **One early crossing into Red no longer blanks the time-to-red forecast for
  the rest of the day** (bd-ac3b). The daemon calibrated on one forecast per
  poll, and a crossing resolves every pending one. A single crossing on ts2
  counted as 429 misses, so the bound stayed at zero for more than eleven hours:
  `sbh status` reported the runway as unknown and the controllers treated any
  filling as imminent. At most 11 forecasts now overlap, spread over the time
  they predict, and a forecast made before there is a bound no longer counts as a
  miss. In a replay of synthetic fill patterns the time without a usable bound
  fell from 34-58% to 0-24%, and a stated bound came true 49-81% of the time
  instead of 37-76%. That is still short of the 90% target, and with a fill that
  keeps accelerating the guard reports low coverage for longer than before.
- **Catalog cleanup sees source trees when it scores.** Its probe never reported
  a `.git`, `Cargo.toml` or `Package.swift`, so a checkout in `~/.cache` was
  nominated on every pass and refused only by the last check before deletion.
- **`sbh doctor` no longer says the service cannot write to home directories.**
  `ProtectSystem=strict` leaves `/home`, `/root` and `/run/user` writable unless
  `ProtectHome=` closes them, and sbh's unit turns that off. Every `~/.cache`
  folder was listed as missing a grant.
- **A tick no longer loses a mount behind leftover probes** (bd-ayby). Probes
  left queued by one tick took every ordinary worker slot of the next, so a
  busy host saw `/` alone for that tick. Mounts under pressure got no response,
  and a running rch staging pass was stopped as `mount_absent`. A tick's own
  mounts now go ahead of leftovers.
- **`sbh compress` no longer refuses an idle file because an unrelated process
  was exiting or starting.** Proving that nothing has the file mapped or open
  needs every process to be readable. A process caught in transition made the
  check incomplete and the file was refused. The check is now repeated briefly.
  A process that stays unreadable is still a refusal, and the reason names it.
- **`sbh scan` no longer offers folders that `sbh clean` refuses** (bd-65u1). A
  build directory with its own `.sbh-protect` was listed for deletion and counted
  as reclaimable: about 75 GiB of hz4's `/data/tmp`. Only `scan --explain` and
  `clean` looked for the marker. Nothing marked was ever deleted.
- **`sbh scan`, `clean` and `emergency` work inside a btrfs subvolume**
  (bd-acv9). A subvolume has its own device number inside its parent's mount, and
  sbh took that for a disk that had changed under it. On trj, where
  `/data/projects` is one, every such command there stopped with "filesystem
  ownership changed while planning". The kernel's mount ID now decides. A
  subvolume and the mount around it also share one free-space target, and
  `emergency` can release a ballast pool that lies beside the subvolume. The
  daemon still does not clean a scan root that is itself inside a nested
  subvolume (bd-401w); `sbh doctor --system` warns about one.
- **`sbh emergency` no longer advises a rerun that cannot help** (bd-nk6r). When
  it could not read an entry in a quarantine, for example because root's daemon
  put it there, it ended with "rerun to continue". It now names the path and the
  reason. The exit code is still 4.
- **`sbh explain --why-not` works beside a dangling symlink** (bd-st2c). One such
  link in the same parent made it fail with SBH-3002, and rch leaves them in
  `/data/tmp` whenever a build directory goes.
- **`sbh ballast verify` no longer calls new files on ZFS corrupted** (bd-m3ic).
  ZFS counts a file's blocks up to 5 s after it is written, so `verify` right
  after `provision` failed every file, and `replenish` then rewrote good files
  and failed its own check. A file written in the last 10 s now gets until then
  to be counted. One that stays short is still reported.

### Tests

- Releases now run the library, CLI and `sbh_mach` tests on a Mac (bd-qwe3):
  the `native-macos` quality-gate stage, called by `scripts/dsr_native_checks.sh`.
  Until now no gate ran the macOS code's tests.
- Five daemon fixtures gave two mock filesystems one identity, so the later
  reading of one could discard the other. Two of those tests failed in 4 of 15
  repeated runs on a Mac before the fix and in none of 15 after it.

## v0.9.7 **[release]**

Compare: [`v0.9.6...v0.9.7`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.6...v0.9.7)

About ninety changes since v0.9.6. On a pressured disk the daemon no longer
re-walks every root every minute and a half, it holds less memory on wide
trees, and it now sees Cargo builds whose `build-dir` uses a template. The
deletion checks hold when a process execs, a path is re-bound, or a lock or
`rch` binary is replaced during a pass. The space report no longer stretches
one large directory over its siblings, and `sbh explain` covers cleanups that
delete nothing.

### Fixed: scanning

- **Event passes at Orange and above are paced like full walks** (bd-zm3w).
  At Orange and above an event pass walks every root, but the empty-pass
  backoff waited only the base interval after it. One host at Critical
  re-walked its whole barren tree every ~96 s, 1,526 empty passes in a row,
  and every pressured host ran 9 to 146 empty full walks an hour. Those passes
  now keep the full-walk backoff, and the idle wait at Red and above is capped
  at 5 minutes.
- **Cargo `build-dir` templates are resolved** (bd-7j5g, bd-s4tl). Any
  templated `build.build-dir` counted as unresolved, so sbh observed nothing
  there and the builds' intermediate output was invisible to discovery.
  `{workspace-path-hash}` now resolves to its literal directory, and
  `{workspace-root}` and `{cargo-cache-home}` resolve from the observed
  manifest and environment, in Cargo config and in the environment. A template
  sbh cannot resolve still fails closed.
- **Linux: installing the first filesystem watches no longer blocks scans**
  (bd-gxce). A slow configured filesystem could delay scans of healthy mounts
  while inotify watches were installed. That work now runs on the existing
  rebuild worker.

### Fixed: deletion safety

- **RCH cleanup approvals stay bound to the tree they approved.** A project or
  tree plan is bound to its native identity, resolved spelling, mtime and
  ctime, and markers are checked again after process inspection. A bind alias
  that changes protected ancestry revokes the approval. A replaced `rch`
  executable is refused for the rest of the pass (bd-srya). When a pass is
  cancelled, times out or is revoked, RCH's helper processes are stopped and
  reaped, even when no later staging pass runs (bd-294w), and output capture
  stays cancellable.
- **macOS: process checks follow exec.** Memory-map and descriptor inventories
  are keyed to XNU's process generation, so a process that execs is read again
  instead of looking unchanged. A short-lived exec or a reused PID is read
  again within the sweep's deadline instead of blocking the batch (bd-pfh7).
  Persistent changes and real permission failures still fail closed.
- **A read-only config file is never replaced** (bd-gv8q). A config change
  writes a new file and renames it into place, which needs only a writable
  directory, so a config made read-only on purpose could still be replaced,
  even by root. sbh now refuses unless the file itself is writable. A change
  that writes nothing still succeeds.
- **An unresolved protected alias refuses cleanup** (bd-gejq) and is reported
  as `ContainmentIncomplete`.
- **Live build directories stay protected** when candidates are scored by
  file identity, in index replay, priority and recursive scans, and CLI probes.
- **Ballast:** the temp root is canonicalized before a release, so a symlink
  alias cannot release the wrong directory; the named ballast lock is checked
  again before each unlink; a refill counts verified bytes rather than slot
  counts, including in the dashboard.

### Fixed: reports and explanations

- **The space report no longer extrapolates one child over its siblings**
  (bd-space-report-estimate-skew-1x0m, bd-4uzd). One expensive first child
  used the whole probe budget and every unreached sibling was assumed to be
  the same size: a 36 GiB project was reported as about 275.7 GiB. Children
  are now probed in turn and only measured blocks are credited. A directory
  the probe cannot follow no longer ends the estimate.
- **`sbh explain`** tells a zero-gain observation from a budget or batch skip
  (bd-dv4m), keeps an explanation when a clean run vetoes every candidate
  (bd-3f3h), and answers `not_found` instead of `unavailable` for an id asked
  before the daemon has created its decision ledger (bd-2cbb).
- **`sbh stats`** labels the window it actually reports and refuses a duration
  too large to represent instead of wrapping (bd-20ej).
- **Forecasts** (bd-hosd, still open). Recurring build and reclaim phases are
  forecast from their net drain. Status and Prometheus publish each mount's
  forecast outcomes and effective action threshold, every entry
  into Red is recorded, and `sbh stats --json` adds
  `forecast.crossings_by_day`. Virtual volumes on one physical device keep
  separate pressure histories (bd-ry35).
- **Quarantine** (bd-5g4t, still in progress). An expired entry that a sweep
  keeps now says why: `policy_hold` in status JSON, the status lines and
  `sbh doctor --system`. A directory admitted by the target-only tier can
  leave quarantine when its root is excluded but not otherwise protected.
  Recovery reports damaged or missing entries even when the approved siblings
  drain.
- **RCH staging journals** name the planned trees apart from confirmed
  removals (bd-n095), and keep the stop reason when the only pressured mount
  leaves admission (bd-ayby).

### Fixed: daemon

- The control socket stays bindable when TMPDIR or the state path is longer
  than the platform's socket limit (bd-x94j).
- When the disk fills after a log file is open, complete JSONL batches go to a
  capped fallback instead of being lost. Re-admitting a refused RAM log mirror
  is bounded (bd-fhwt), and stderr log capping works only on the file it
  verified.
- Deletion-regret observation runs on its own worker, off the
  pressure-monitoring thread, with at most 4,096 pending watches.
- Histories of mounts that went away are released without losing recovery
  state.

### Changed

- **Lower peak memory on wide scans** (bd-af3g, still open). Scans share
  immutable open-path and active-reference snapshots, share resume exclusions
  across workers, stream scoring with compact safety receipts, bound held
  previews and keep scratch attribution to one prefix per depth. Every veto
  and alias check is kept. The bead stays open for field numbers from the Mac
  Studio.

### Installer and update

- `install.sh` reads compact GitHub release listings, discards a failed `gh`
  listing so curl can still find the public assets, and names the package in
  the `cargo install` fallback (bd-hr59).
- `sbh update` and setup bound the installed binary's `--version` probe and the
  signature fetch, and require a real version line (bd-8e2m).

### Tests

- Fixtures that failed only under load on shared Linux workers are isolated:
  daemon, quarantine and accounting (bd-mgc5), privileged mount tests (bd-c4n2),
  the real ext4 reserve tests (bd-1yt5, bd-tzl2), single-device Orange runs
  (bd-v9h6, bd-bm42) and the inotify handoff fixtures (bd-gxce).

## v0.9.6 **[release]**

Compare: [`v0.9.5...v0.9.6`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.5...v0.9.6)

Three fixes. On a busy Mac, a process caught between fork and exec no longer
stops every deletion batch, and scratch under macOS's `/var/tmp` is treated as
temporary. On every platform, `sbh config set` and `sbh tune --apply` change
only the values they set and keep the rest of the file.

### Fixed

- **macOS: a briefly unreadable process no longer stops deletion batches**
  (bd-pfh7). Before deleting, the executor checks which build processes are
  using the candidates. A process whose arguments or working directory could
  not be read counted as an unknown builder, and the whole batch was refused as
  `open_scan_incomplete`. On a Mac Studio running about 4,100 processes that
  refused about a quarter of batches; the unreadable processes were exiting, or
  between fork and exec. Running as root, sbh now reads such a process again,
  up to 10 times 50 ms apart and within the check's own deadline. One that has
  exited held nothing; one that has become readable is checked normally; one
  still unreadable after the last try blocks the batch as before. Without root
  nothing is retried, because other users' processes stay unreadable. When the
  memory-map check misses its deadline, the error now says how far it got and
  which process it was on.
- **macOS: `/private/var/tmp` is a temporary root** (bd-qwe3). macOS spells
  `/var/tmp` as `/private/var/tmp`, which is also how sbh's macOS scanner roots
  name it, but two checks knew only `/private/tmp`. Scratch directories there
  were classified as unknown instead of temporary scratch, and the daemon never
  sped up the age threshold for old temporary trees there. Both checks now
  include it. `/private/var/tmpx` is still not a temporary root.
- **`sbh config set` and `sbh tune --apply` keep the rest of the file**
  (bd-dpef). Both commands rewrote the whole config from the parsed values,
  dropping every comment and re-sorting every table and key. They now edit the
  file in place and change only the keys they set. A replaced value keeps its
  trailing comment; a new key goes at the end of its table. The backup and the
  validate-before-write check are unchanged.

### Tests

- The macOS library suite no longer fails on Linux-shaped fixtures (bd-qwe3):
  five fixtures now use macOS file-system facts (APFS mounts and allocation, no
  `/dev/shm`, UTF-8-only names, no renaming a read-only directory), and two
  executor tests that sweep the real host's processes are skipped on macOS
  unless run with root and `--ignored`. Two intermittent macOS failures remain
  open.

## v0.9.5 **[release]**

Compare: [`v0.9.4...v0.9.5`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.4...v0.9.5)

Two scanner fixes. On macOS a slow `diskutil` no longer piles up: sbh runs at
most one at a time and backs off after a failure. On every platform, passes
that walk only the roots with filesystem events no longer delay the next pass
over every root when they find nothing.

### Fixed

- **macOS: one `diskutil` at a time, with a backoff after a failure**
  (bd-rju2). APFS capacity metadata comes from `diskutil apfs list`, cached for
  5 minutes. When `diskutil` ran past its 5 s timeout, nothing remembered the
  failure, so every filesystem-stats call started another one. On a host with
  many mounted disk images the daemon kept several running at once, which made
  `diskutil` slower still for everything else on the host. Now at most one
  runs. After a failure none starts for 30 s, doubling with each further
  failure up to the 5-minute cache lifetime; a success ends the backoff. A
  caller that would have waited uses statfs figures at once, and the warning
  says how long the backoff lasts. The CLI keeps its on-disk copy of the
  inventory only in the per-user temporary directory (`TMPDIR`), never in a
  shared one and never when running as root, and creates the file exclusively
  before renaming it into place.
- **Empty event-scoped passes no longer push out the next full walk**
  (bd-3hw8). At Green and Yellow a pass walks only the roots that have
  filesystem events. When such a pass found nothing, it grew the backoff that
  also paces passes over every root, so the next full walk at Orange and above
  could wait out a streak built by passes that never looked at most roots, and
  a run of them could count toward Red's terminal idle. Passes that walk every
  root now keep their own streak of empty results, and a request that will walk
  every root waits only on that streak. Dirty-root passes are paced as before.
  The empty-pass log line says which kind of pass it was and when the next full
  walk may run.

### Tests

- macOS: the test that the mount-list hot path spawns no child process counts
  spawns per thread, so a child spawned by a test running in parallel no longer
  fails it.

## v0.9.4 **[release]**

Compare: [`v0.9.3...v0.9.4`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.3...v0.9.4)

Two fixes to the rch staging tier, both found with the stop reasons 0.9.3
added. The tier refuses an rch too old to keep source custody, which could
remove source content rch had retained, and a brief memory-pressure reading no
longer ends a pass whose cleanup authority it does not change.

### Fixed

- **The rch staging tier never runs an rch that predates source custody**
  (bd-ttxc). The tier carries out rch's own plan: `rch cache clean` dry runs,
  then `--execute` per project. rch keeps source-content containers, including
  retained pairs, and retention-held trees out of `cache clean` from 2.1.38.
  Older releases plan them as ordinary staging and remove them. Hosts whose
  root-visible rch was 2.1.37 lost retained source content this way, even
  where the build workers had been upgraded. Admission now runs `rch --version`
  on each trusted candidate. It refuses one older than 2.1.38, or whose
  version cannot be read, and says why in the existing "no usable rch" note.
  A refused rch runs nothing.
- **A memory-pressure blip no longer ends an rch staging pass** (bd-ayby).
  Every applied change of the memory row stopped a running pass. In the
  default matrix all memory rows share one cleanup column, so the stop removed
  no authority. A pass now stops on a memory change only when that change
  alters the cleanup action at some disk level. On one host, 4 of 7 passes in
  a day had ended this way, each having listed no trees. The brief Warn
  readings there came mostly from sbh.service's own cgroup reclaiming at its
  memory limit; they still lighten the scan.

### Tests

- The CPU-budget daemon test names where an excess went when it fails
  (bd-skat). A release-worker test waits for the worker's own stall rather
  than the first stall on the mount (bd-1yxo).

## v0.9.3 **[release]**

Compare: [`v0.9.2...v0.9.3`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.2...v0.9.3)

Follow-up to 0.9.2 from its rollout. The RAM log mirror is no longer refused
by mount churn elsewhere on the host or by CPU-quota throttling; the rch
staging tier says why a pass stopped and how long it ran; `sbh check` reports
an unbound unprotected verdict as unverified instead of dropping it.

### Fixed

- **The RAM log mirror is no longer refused by unrelated mount churn or CPU
  throttling** (bd-0b7u). Before mirroring the log into RAM, sbh observes its
  cgroup's memory limits. That observation failed when any mount on the host
  changed while it ran (ZFS datasets, overlays and network namespaces churn
  all the time on some hosts), and when it took over 100 ms of wall time,
  which one CFS throttle stall of sbh.service's CPU quota can cause. It now
  compares only the cgroup2 mount records between its two reads, and allows
  500 ms. On 0.9.1 these refusals came to 13 a day on one host and 5 on another.
- **`sbh check` reports an unbound unprotected verdict as unverified**
  (bd-2k81). The daemon's "nothing to reclaim" verdict for the checked mount
  counted only when the daemon also held a current rate for that mount; with
  none (just after a start, after a stall, on a mount it does not observe)
  the verdict vanished from the output. It now appears in the JSON with
  `"verified": false` and `"why_unverified"`, and a human-mode note on stderr
  says why; it still does not make the check fail.

### Added

- **The rch staging tier logs why a pass stopped and how long it ran**
  (bd-ayby). A pass ended early logged only "rch stopped with the pass". The
  pass line now ends with `; ran <N>s` and, when stopped, `; stopped: <reason>`
  (`mount_absent`, `level_eased`, `disabled`, `not_enforcing`, `no_pressure`,
  `config_changed`, `policy_revoked`, `observation_gap`,
  `memory_level_changed`, `pressure_observations_lost`, `shutdown`, or
  `policy_or_recovery_hold` when a recovery hold or the policy engine stopped
  it). The first reason given wins.

## v0.9.2 **[release]**

Compare: [`v0.9.1...v0.9.2`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.1...v0.9.2)

Fleet-findings release for 0.9.1. A quarantine purge no longer discards the
batch it overlaps or cuts a removal in half; an idle Yellow mount gets a scan
verdict, so it can park and refill its reserve; the RAM log fallback is no
longer refused by page cache; bind aliases with differently aged readings no
longer flap their mount's alert.

### Fixed

- **Quarantine first chance no longer refuses the batch** (bd-0zty). While a
  quarantine purge held a mount (at most 5 s), every candidate admitted on it
  was refused with its whole batch, and the hold was re-checked between
  unlinks, so a purge that started mid-removal left half a tree (one canary:
  1554 entries into a cargo target). An admitted candidate now waits out the
  hold, bounded by its lease, and then meets the pressure the purge left; the
  quarantine and compression first-chance checks gate admission only.
- **Idle Yellow mounts get a verdict** (bd-e4zs). At Green/Yellow a root with
  no filesystem events was skipped and reported unvisited, so a woken mount
  with nothing changed never got a verdict, stayed in Reclaim, logged an empty
  scan every tick and never refilled its ballast. Each root is now walked
  whole once under the current configuration (again after a reload). When a
  root whose walk completed is later skipped with nothing changed, its mount
  takes a verdict from the skip; the skip does not count as a scan for the
  scan scheduler.
- **RAM log fallback counts reclaimable cache** (bd-7x2a). The fallback to
  `/dev/shm` needs headroom under every finite cgroup `memory.high` /
  `memory.max`, measured against `memory.current`, which includes the page
  cache and dentries the scanner itself warms (sbh.service at 738 of 768 MiB
  with 59 MiB anonymous). It was refused 5 to 77 times a day per host, when
  the disk was under pressure. Clean, unmapped file cache and reclaimable slab
  from `memory.stat` now count as free; anonymous and shared memory, the
  fallback's own tmpfs pages included, do not.
- **Bind aliases keep their mount in every tick** (bd-svk7). A reading older
  than one already accepted for the same filesystem through another mount
  point (a bind alias) was dropped, taking its mount out of that tick, so an
  uncovered alert there alternated with "pressure on ... cleared" every 0.5 to
  1 s. That mount now uses the newer reading's counters for the tick; with no
  current reading of the filesystem it still fails. Only a mount point of the
  same size borrows them: a same-device mount with its own capacity (a project
  quota directory) is a separate capacity domain and fails that tick as before.
- **`explain --why-not` names why a tree is opaque** (bd-t73s). The note said
  only "part of an opaque tree (SignalOnly)"; it now carries the reason too,
  for example "target-like directory lacks cargo/temp context".

## v0.9.1 **[release]**

Compare: [`v0.9.0...v0.9.1`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.9.0...v0.9.1)

Fleet-findings release for 0.9.0. A protected tree no longer keeps every
other off-root rch staging tree from being pruned; ZFS datasets keep their
mount state across ticks; slow state writes no longer demote the policy; the
macOS daemon stops exiting on allocator-retained memory and bounds its own
stderr log; `sbh stats` and `sbh status` report pressure and freed bytes as
they are.

### Fixed

- **rch staging: one refused tree no longer keeps its siblings** (bd-rizv).
  rch prunes whole projects, and every off-root build lands in one project
  (`offroot/<hash>`), so a `.sbh-protect` committed inside one copy of a repo
  kept 130 GiB of idle siblings on a Critical worker. When a project cannot be
  pruned whole, each of its trees that passes the marker, path and process
  checks on its own is now pruned separately, after an rch dry run shows the
  whole tree idle. Works with the deployed rch (nested `--base`).
- **ZFS mounts no longer reset every tick** (bd-3ljr). A ZFS dataset's
  reported size is `used + pool available` and moves whenever any dataset in
  the pool writes; sbh read that as a replaced filesystem and, on nearly every
  tick, dropped the mount's controller, rates and forecast and cancelled the
  quarantine sweep (3,443 resets in 10 h on one host). A pooled filesystem's
  identity is now its mount binding.
- **A slow state write is not a failed one** (bd-mdkk). A publication still
  in flight past its 10 s stall budget was counted as a serialization failure,
  which demoted the policy from enforce to fallback_safe and back dozens of
  times an hour under build I/O. It is now logged as slow; a write that does
  fail still counts.
- **macOS daemon RSS exits** (bd-af3g). Before judging RSS against its
  limits the daemon returns memory that malloc keeps only for reuse
  (`malloc_zone_pressure_relief`; 131 MB of a 456 MB footprint on one host)
  and measures again.
- **Unbounded macOS stderr log** (bd-af3g). launchd's `sbh.err` is never
  rotated (one host: 399 MB, 1.25 million lines). The daemon now trims it in
  place to its newest 8 MiB once it passes 64 MiB, logs the special-location
  "scan channel full" line at most hourly with a count, and the forecast
  calibration line every 10 minutes instead of every minute.
- **`sbh stats` pressure** (bd-f2w1). A level held since before the window
  is carried into it, so a host that has been Critical all window no longer
  reads green with 100% free; a window with no sample at all reports unknown.
- **`sbh status` on macOS** (bd-f2w1) no longer lists `devfs` (always full)
  as a Critical mount, which made every Mac's overall level Critical.
- **Freed bytes are labelled as estimates** (bd-f2w1). `stats` and `status`
  freed bytes are apparent sizes at decision time; APFS clones, hard links
  and snapshots free less (54 Chrome code-sign clones counted 17.5 GiB while
  the volume gained about 150 MB). JSON adds `total_bytes_freed_basis` /
  `bytes_freed_basis`.

### Changed

- **Default walker threads capped at 8** (bd-3ljr). The default was
  `nproc / 2`; on a 64-thread host 32 threads spent 68.9 CPU-s on a scan that
  4 threads finished in 25.1 CPU-s and nearly the same wall time (12.9 s vs
  11.2 s), and under the daemon's CPU budget the extra threads only shortened
  each pass. An explicit `scanner.parallelism` is unchanged.

## v0.9.0 **[release]**

Compare: [`v0.8.0...v0.9.0`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.8.0...v0.9.0)

Reclaim-effectiveness and recovery-audit release. Bounded scans now keep
tagged caches, Cargo unit-layout profiles (including Cargo 1.100 build roots,
`#45`) and SwiftPM products reclaimable within their budgets, while every
Cargo profile, configured build directory and nextest output directory is
protected before its build root is touched. `sbh emergency` records each
removal in private JSONL receipts, can require verified free-space and inode
targets, and releases verified ballast before cleaning artifacts. Per-user
tmpfs quota pressure is reported in status, the dashboard, metrics and alerts.
Ballast, quarantine and notification state is now kept per filesystem, so one
stalled or replaced mount no longer blocks recovery on the others.

### Added

- **Emergency recovery receipts and audit history** (bd-e7rx). Every
  `sbh emergency` removal attempt, completion and incomplete removal is written
  to private, independently readable JSONL receipts, kept on a recovery root
  when state storage fails, included in chronological deletion history,
  searchable across runs and decision ledgers, and resolved by `explain`.
- **Verified emergency targets.** `sbh emergency` reports, and can require,
  verified free-space and inode recovery targets, stops walking once they are
  met, releases verified ballast before artifact cleanup, and focuses on the
  pressured roots. Extended targets require explicit force.
- **Per-user tmpfs quota pressure** (bd-z7zu). Byte and inode quota exhaustion
  appears in `sbh status`, the dashboard and Prometheus output, raises daemon
  alerts, and is checked for the caller before a requested write is admitted.
- **SwiftPM build products** are recognized, measured separately from
  dependency state, and reclaimable (including in Git worktrees and exported
  source packages); dependency stores are preserved.
- **Cargo reclaim coverage.** Untracked Cargo output under a scanned workspace
  parent, completed Cargo Git checkouts (local work preserved), unit-layout
  build profiles and shared multi-profile build roots are reclaimable.
- **Offline ballast release.** A selected filesystem's ballast can be released
  while the daemon is offline, and verified ballast can be released without
  loading the configuration.
- **Updates verify published Sigstore bundles** when a release advertises them.
- **Linux scanner watches configured directory symlinks.**

### Changed

- **Strict daemon reloads reject unknown settings atomically.** Validate a
  host's configuration with the new binary (`sbh --config <path> config
  validate`) before upgrading a running daemon.
- **Extended emergency recovery targets require explicit force.**
- **Scans are paced** and a pause token stops the walker between directories;
  live scan budgets apply while deep reclaim candidates are measured.

### Fixed

- **Cargo build protection.** Every Cargo profile is protected before its
  build root is reclaimed; configured build directories (Linux and macOS) and
  nextest's explicit and remapped output directories are protected; incomplete
  Cargo activity observations never look idle.
- **Ballast reserves per filesystem.** Refill and repair bind to the discovered
  filesystem and locked pool directory; independent pools rebuild when one
  filesystem stalls; growth pauses under Critical memory pressure and on native
  filesystem recovery; recovery timing is learned from successful reclaim;
  configured ballast is released before full startup discovery; disabled
  automatic provisioning is honored throughout maintenance (bd-v6qn); release
  and restoration outcomes are reported accurately.
- **Quarantine.** One retention cap applies across configured mount stores,
  fallback stores are reclaimed under shared-device budgets, held payloads are
  recovered after device renumbering (bd-q3dv), failed automatic purges back off
  and surface operator holds, and inventory uncertainty shows in status and the
  dashboard.
- **Daemon resilience.** Pressure is resolved and reported per filesystem and
  exhausted resource; deletion failures are isolated by filesystem; telemetry,
  burst-history, operator ballast and scan-admission I/O stay off the
  pressure-monitoring loop; failed workers are detected before pressure
  sampling; recovery stays active during lock metadata exhaustion; live reloads
  stay bound to the active persistence owners (bd-rldp); a recovery incident
  re-queued while its mount lookup was in flight is admitted once.
- **Deletion safety.** Running executables and file mappings are rechecked
  before removal; safety vetoes persist across aliases, invalidation and
  restarts; bare Git repositories and linked worktree metadata are protected
  (`#33`); Git markers observed anywhere inside a candidate are honored;
  queued and active reclamation stays bound to its original namespace and live
  policy; recursive reclamation is cancellable and reports partial removal.
- **macOS paths in history and recovery.** `sbh explain --path` finds
  decisions recorded under a linked spelling such as `/tmp` or
  `/var/folders`, which resolve into `/private`; a quarantine entry that
  kept only its protection marker after a restore no longer blocks
  `sbh undo` for every path beneath its store.
- **Notifications** retry every destination until accepted, rearm when
  destinations or mounts change, and keep quota alert bursts from crowding out
  filesystem pressure notifications.
- **Newly eligible targets are reclaimed on the pass that finds them.** A
  target refused on an earlier pass (for example, while still too young) kept
  that stored refusal until the next pass ended, so every target that became
  eligible waited one more backed-off pass (up to about 80 s under pressure).
  The walk's fresh verdict on the same object now decides; stored vetoes on
  descendants and other spellings of the path, and fresh refusals, still hold.
- **A pass whose every candidate is refused at execution says why**
  (`executor reclaimed nothing: all N candidate(s) were refused at execution
  (reason=count)`) instead of logging nothing.
- **Build hygiene.** The macOS test build compiles again and `clippy -D
  warnings` is clean on Linux and macOS for both shipped feature sets.

### Known limitations

- While the quarantine purge has its first chance on a mount, every deletion
  there is refused for that pass, and the scanner backs off as if the pass
  found nothing (bd-0zty).
- A Yellow mount woken (for example by a configuration reload) while no file
  under its roots has changed stays in reclaim, scanning nothing each tick,
  until a change arrives (bd-e4zs).
- Two mount points of one filesystem whose readings were taken at different
  times can drop one of them from a pressure tick; an uncovered, pressured
  alias can then alternate between "reclaim unavailable" and "cleared"
  (bd-svk7). No such layout was found on the hosts checked.

## v0.8.0 **[release]**

Compare: [`v0.7.17...v0.8.0`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.17...v0.8.0)

Major hardening and release-packaging milestone. Release binaries now ship
with the `tui` cockpit enabled by default (`#32`), `release-provenance.json`
records the repository's pinned toolchain (`#37`), and bundled SQLite and
`rustix` dependencies are updated to resolve `RUSTSEC-2026-0459` and
`RUSTSEC-2026-0486` (`#43`). Across the daemon, monitor, scanner, and CLI,
this release hardens predictive forecasting against post-burst and idle-baseline
false positives, preserves active leases and operator `protected_paths` globs
through final deletion and quarantine authorization, pauses mutating quarantine
sweeps during mount recovery, preserves forecast evidence across shared pool
aliases, applies live telemetry limits on config reload, and adds rotation-safe
`sbh log --follow`.

### Added

- **Interactive `tui` cockpit shipped in release binaries (`#32`).** All four
  release platform builds (`linux/amd64`, `linux/arm64`, `darwin/amd64`,
  `darwin/arm64`) are compiled with `--features cli,daemon,sqlite,tui`, matching
  `Cargo.toml` and `AGENTS.md`.

### Security

- **Upgraded bundled SQLite and `rustix` dependencies (`#43`).** Updated
  `rusqlite` to `0.41.1` (`libsqlite3-sys` `0.39.1`, fixing `RUSTSEC-2026-0459`
  / SQLite CVE-2026-119375) and pinned `rustix` `1.1.6` (fixing
  `RUSTSEC-2026-0486`).

### Fixed

- **Bounded idle-baseline and post-burst forecasts across all free-space percentages** (bd-hosd, bd-xx4i).
  Uncorroborated EWMA forecasts now apply the calibrated median-rate cross-check
  and latest observed interval-rate floor at every free-space percentage,
  preventing transient allocation spikes and idle post-burst tails from triggering
  false Critical or preemptive cleanup actions while keeping immediate rescue
  for genuine sustained rapid writers.
- **Complete deletion-boundary protection across subtrees, active leases, and final authorization** (bd-13xn, bd-8nuw, bd-r4t8).
  User-configured `protected_paths` globs, active leases, sacred stowaways,
  tracked Git contents, and standalone `rustc` compiler locks are renewed
  through the final bounded containment check before both direct unlink and
  quarantine, including unresolved alias refusal and post-store ancestor checks.
- **Recovery-safe ballast reserve observation and quarantine pause** (bd-36qj, bd-uo23, bd-9mmu, bd-ynmt).
  Shared ballast pool aliases honor a common recovery retry deadline, externally
  provisioned reserve files are released after the entry tick, cross-device
  reclaim is scoped to reachable mounts, filesystem observations do not starve
  behind stalled mounts, and mutating quarantine sweeps are cancelled and
  suppressed while a mount (or its shared pool) is in `MountState::Recovery`.
- **Release provenance records the repository's pinned Rust toolchain (`#37`).**
  `scripts/release_gate_and_package.sh` and `scripts/release-manual.sh` now
  invoke `rustc --version` inside the repository root so `rust-toolchain.toml`
  applies instead of the packager host's default toolchain.

- **Activity-log following survives rotation and preserves JSON records.**
  `sbh log --follow` keeps its cursor across the initial tail, drains renamed
  files, and detects copytruncate even when output blocks or the replacement
  grows past the old cursor. Partial records wait for their newline; reverse
  tailing bounds memory independently of log size. JSON output preserves
  original fields and frames damaged lines as explicit diagnostic records.
- **Live telemetry reloads apply memory and calibration limits immediately.**
  Existing mount monitors now adopt the configured rate-history bound and
  guardrail observation limits; shrinking a window retains its newest evidence,
  and reloading cannot clear a drift alarm or manufacture calibration samples.
  RSS warning and exit limits take effect on the next daemon tick without
  resetting the run identity, counters, or warning cooldown on unrelated reloads.
- **A sustained writer keeps protection as exhaustion approaches** (bd-hosd).
  Crossing into the immediate forecast no longer discards measured consumption
  and lets an older, slower burst median cancel cleanup or ballast rescue.
  The fast rate must agree with the measured windows before receiving that
  corroboration, so a short allocation spike cannot borrow a slow writer's proof.
- **Fresh compiler caches retain their complete idleness evidence** (bd-homj).
  Standalone rustc incremental-cache recognition inspects every member; its
  newest modification time now follows the candidate through daemon pre-scans,
  index replay, both scanner modes, and CLI scoring. A later bounded sample
  cannot make a large recently used cache appear old enough for cleanup.
- **Predictive protection continues across mixed-pressure volumes** (bd-4etu).
  A pressured peer no longer suppresses a Green filesystem's own forecast
  cleanup or imminent-danger ballast release. Controller scans carry their
  scoped predictive score permission without queueing a duplicate plain pass;
  fallback recovery remains per mount and respects recovery holds and backoff.
- **A stop during startup is an orderly stop** (bd-jg93). `sbh update`
  restarts a loaded service itself, so a `systemctl restart` right after it
  stopped the new daemon while its first filesystem observations were still
  pending. The daemon exited with status 2 and a false SBH-2001, and the unit
  was marked failed. It now finishes the shutdown sequence (final state,
  stop event, log flush) and exits 0.

## v0.7.17 **[release]**

Compare: [`v0.7.16...v0.7.17`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.16...v0.7.17)

Fixes from the v0.7.16 rollout. Runway forecasts use net consumption
over an elapsed-time window, so build bursts no longer swing a mostly full
disk between "full soon" and "never fills" (bd-hosd). A daemon tick after a
long sleep no longer fails on expired filesystem observations. On one Mac
that failure revoked every target-only pass, and its build SSD sat at
Critical with nothing deleted (bd-8x8n). On Linux, a process exiting during
the memory-map sweep no longer holds every reclaim candidate for the pass.
The proof that all of a process's threads are exiting now also covers
threads its task listing missed (bd-jo30, bd-q29t). Deletion refuses
incomplete containment evidence, and on macOS one APFS container is one
filesystem.

### Fixed

- **Stable distant forecasts on bursty build disks** (bd-hosd). Runway
  projections use signed net consumption over an elapsed-time window, so
  temporary allocations and frees cannot alternately imply imminent full
  and "never fills" on a mostly full disk. Near-boundary response remains
  immediate; a sustained new writer, recovery or stop replaces the old
  rate after a short persistence check. State and status expose the
  projection rate separately from the immediate EWMA measurement.
- **Keep nearly collapsed forecasts honest** (bd-hosd). When calibration
  recovers from a zero lower bound, its first positive bound can still be
  only a tiny fraction of the point forecast. The daemon, CLI and dashboard
  now keep that runway unknown until the bound retains at least one percent
  of the point. Controllers retain the exact conservative bound; warnings
  can still come from an independent evaluation of the unadjusted forecast.
  Genuine short forecasts and already reached thresholds remain reportable.
- **A process exiting during the memory-map sweep no longer makes the sweep
  incomplete.** Linux releases a process's address space before the process
  becomes a zombie, so a process caught mid-exit reads empty maps while it
  is still running or in disk sleep. Each such exit made active-reference
  visibility incomplete for that pass, and candidates are held whenever it
  is: 132 passes on one build worker and 110 on another in 4.5 days, the
  most common cause on both. Empty maps are now explained when every thread
  of the process is proven to be exiting. A maps read that fails because
  the task was reaped after the open is judged the same way (bd-jo30).
- **Exit evidence for a multi-threaded process covers threads its task
  listing missed.** The executable sweep accepted a process whose listed
  threads were all exiting, but one `/proc/PID/task` listing can miss a live
  thread: one started after the listing, or one skipped when the kernel's
  listing stops early at a thread that was just released. The proof now
  also requires the process's own count of unreleased threads, read twice
  from a record that shows the process exiting, to equal the exiting threads
  it read, and rereads each of them in between to confirm it is still there
  with the same start time. The memory-map sweep uses the same proof, so a
  process whose threads are all exiting no longer holds the batch there
  either (bd-q29t).
- **One APFS container is one filesystem on macOS.** The daemon always
  watches the system root, and on macOS `/` is the sealed, read-only system
  volume, which reports the same container free space as the Data volume.
  A full container therefore produced a second predictive warning for the
  same space and, every alert interval, a critical "nothing sbh can reclaim
  on /" notice (191 of them on one Mac under v0.7.15). The writable Data
  volume now stands for the system root on macOS.
- **A pressure tick after a long sleep no longer fails on expired
  observations.** Filesystem observations are refreshed when the daemon asks
  for them and expire after twice the poll interval, while the tick throttle
  and CPU budget sleep 15-60 s. The first tick after such a sleep found
  every observation expired, failed with "no filesystem stats available for
  any root path", and withdrew pressure authority, which revoked every
  target-only pass in flight. On one Mac that happened once a minute, and
  every 14 s while its build SSD was Critical, so the target-only tier
  deleted nothing. A tick now waits up to 2 s for the first refresh it
  starts for each path. It does not wait on a probe still stalled from an
  earlier tick, and the wait does not count toward the tick throttle's
  slow-tick backoff. When a tick does fail, it names each path's error. On
  macOS the Data volume, which stands for the system root, also keeps the
  probe worker reserved for the system root (bd-8x8n).
- **Deletion refuses incomplete containment evidence.** A repository or
  protection-marker walk that cannot open a directory, read an entry or
  its type, or read a Git file now retains the candidate instead of
  clearing it. Removal and quarantine apply the same boundary at the
  moment of deletion. Readable empty cache markers remain supported.

## v0.7.16 **[release]**

Compare: [`v0.7.15...v0.7.16`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.15...v0.7.16)

Fixes from the v0.7.15 rollout. In its first 24 hours, v0.7.15 sent 338
"Predicted disk full in 0m" notices across the fleet, 154 of them at CRIT
on one host with 60-87 GB free. A forecast whose conformal lower bound has
collapsed now reports its runway as unknown (bd-hosd). A sandboxed service
no longer repeats each predictive warning once per `ReadWritePaths=` entry
(bd-6brv). Budgeted scans of very large directories reach the deep
candidates they used to time out before (bd-kf7k). Automatic cleanup is
bound to the filesystem that asked for it, and a Green pass may start
cleanup early on a filesystem whose own forecast says it will reach Red.
New: `sbh blame --deleted-open` finds deleted files that still hold disk
space.

### Added

- **Diagnose deleted files that still occupy disk space.** On Linux,
  `sbh blame --deleted-open` inventories unlinked regular files retained by
  visible process file descriptors, executables, and memory mappings, without
  requiring daemon history or a working configuration. It reports allocated
  blocks separately from logical length, deduplicates shared inodes, and
  identifies holding processes and their observed mounts. JSON schema
  `sbh.deleted_open.v2` preserves native pathname bytes and explicitly marks
  incomplete inspection, unsupported platforms, and unknown totals. Deleted-looking
  mappings whose allocation cannot be verified remain separate evidence,
  excluded from byte totals, and make the report incomplete.
  Inspection is bounded by time and inventory limits; it never signals a
  process or truncates a descriptor. These observations are not a promise of
  reclaimable space and exclude processes hidden from the caller's namespace.
- **Predictive cleanup at Green.** When a filesystem's own forecast says it
  will reach Red, a Green daemon pass may start cleanup there early. The
  request carries the forecast's filesystem observation and its scoring
  snapshot through the scan and deletion queues. Queued work is revoked if
  the forecast, the filesystem's identity, the scoring policy or the
  freshness of the observation changes. Permission is checked again before
  policy evaluation and at the deletion boundary. Green's other rules still
  apply, including the 12-hour idle hold.

### Changed

- **Automatic cleanup stays on the filesystem that triggered it.** Pressure
  requests, event templates, index replay, pre-scan and deletion batches
  carry the sampled mount and root identities. Ownership is renewed before
  policy admission and after the final inspection, for both unlink and
  quarantine. On Linux, native mount IDs reject a same-device bind mount
  substituted for the observed one. Cross-device walks only lead to the
  triggering mount. Special-location alerts cannot authorize cleanup on
  another filesystem. Fallback recovery runs one scoped pass per observed
  mount.

### Fixed

- **No "disk full in 0m" from a collapsed forecast bound** (bd-hosd). The
  forecast's lower bound can collapse to 0 while its point estimate is
  positive, after a run of badly missed predictions. Notifications,
  `sbh status`, `sbh check --predict` and the dashboard now report that
  runway as unknown instead of "0 minutes". Control stays conservative,
  and a warning the historical consumption rate corroborates is still sent.
  The dashboard reads the selected mount's published Red horizon instead of
  assuming a 100 GiB filesystem. It also refuses stale, stopped, invalid and
  zero-confidence projections, and shows each compact overview card's
  content again.
- **One predictive warning per filesystem** (bd-6brv). Under systemd each
  `ReadWritePaths=` entry is its own bind mount of the same filesystem, and
  v0.7.15 sent every predictive warning once per entry: 6 times on one host.
  Warnings are now keyed by device and name the shortest path, at the most
  severe level.
- **Budgeted scans reach deep work in very large directories** (bd-kf7k).
  A scan now keeps and checkpoints its depth-first position inside oversized
  entries across slices and restarts. It scores what it finds before
  acknowledging it, and starts child continuation at once instead of
  spending the pass on breadth-first siblings. Each root admitted to a scan
  keeps two nested reader slots. Every resumed position is checked again
  for scope, exclusions, protection and symlinks. Checkpoints move to
  format v5, sized for all five bounded path histories.
- **Quarantine checks live authorization again just before the move.** After
  quarantine preparation and fsync, both live guard channels are renewed
  immediately before the descriptor-relative move. A refusal leaves the
  source in place and rolls back only the unchanged reservation.
- **Cleanup targets and undo.** A non-finite free-space target is rejected,
  and capacity is renewed before mutation. `sbh undo` finds fallback
  quarantine stores within the requested scope, including aliased spellings
  of an explicit path. It binds the restore to the reviewed manifest and
  reports an incomplete search instead of a partial list.
- **Sandbox write admission reads the visible mount topology.** Mounts
  covered by other mounts remain in mountinfo. Pathname depth or record
  order used to veto writable candidates, or report a real read-only
  incident as a sandbox denial. The visible mount map is now built from
  mount IDs and parent links. Malformed or ambiguous topology counts as
  unknown, and the executor's fresh checks still decide.
- **Decision-log deduplication holds past its cache.** A stable scan of more
  than 262,144 artifact versions used to clear the cache and rewrite every
  verdict on every pass. Uncached observations are now resolved with one
  indexed SQLite lookup of the path's latest record.
- **Configuration writes are staged, validated and backed up.** `install`,
  the wizard, `config set`/`reset`, `tune --apply` and policy promotion or
  demotion publish config.toml through one writer. It creates an exclusive
  staging file beside the destination and validates it against that
  destination's defaults before an atomic rename. Each write keeps its own
  synced backup and preserves Unix ownership, permissions and a valid
  config symlink. A dangling or non-file destination is refused.
- **Interactive cleanup renews safety checks after each answer.** Both
  `clean` and `emergency` now send accepted candidates through the full
  executor, including fresh pressure and active-reference checks, protection
  and identity validation, receipts, and batch failure limits. Disk recovery
  while a confirmation prompt is open can therefore stop the removal.
  Interactive reports preserve observed byte accounting, quarantine outcomes,
  and deletion failures; failed work returns partial-success status instead
  of silently succeeding. An input or output failure retains the report of
  work already completed, and EOF or quitting keeps unconfirmed items.

## v0.7.15 **[release]**

Compare: [`v0.7.14...v0.7.15`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.14...v0.7.15)

Fixes from the v0.7.14 rollout. Under a systemd unit with
`RestrictSUIDSGID=`, a live Cargo build no longer holds every deletion
(bd-mun4); one host at Red had deleted nothing for a day. Lossless
btrfs compression and RAM-scratch attribution work under that filter
too. Green and Yellow passes now hold every candidate idle less than 12
hours, as v0.7.14 meant to (bd-i9uh). Predictive alerts, cleanup and
ballast release act per mount, on that mount's own forecast. A
budget-stopped scan of a huge tree keeps its progress across passes,
reloads and restarts (bd-kf7k), a reload that removes a root releases
its directory handles (bd-656i), and btrfs compression no longer
rewrites a file with one raw block left on every pass (bd-rxq5). On
macOS the desktop notification channel is on by default, at Critical
only (bd-z1nm).

### Changed

- **An incomplete active-reference sweep names itself.** A candidate held
  because sbh could not see every process's references used to say only
  "active-reference inspection did not cover every visible process", whichever
  of five sweeps had fallen short. The reason, in `explain --why-not` and in
  the daemon's `active-reference visibility incomplete` log line, now names
  the source: the process list, the build-directory, open-file or executable
  sweep, or the memory-map sweep (with its error).
- **On macOS the desktop channel is on by default, at Critical only**
  (bd-z1nm). The daemon there is a root LaunchDaemon. Its journal and file
  channels land in `/var/log/sbh/sbh.err` and `/private/var/sbh`, where
  nobody looks: on one Mac a Critical swap and disk event preceded a kernel
  panic by 40 minutes, unseen. New macOS configs list the desktop channel and
  enable it at `critical`. It reaches the console user's Notification Center
  and does nothing when nobody is logged in. Configs written by an older
  install keep their explicit `enabled = false`. Other platforms keep it
  opt-in.

### Fixed

- **Lossless Btrfs compression works when a service blocks `openat2`.**
  Explicit file inspection, recursive discovery and eligibility probes now
  share the verified descriptor-based fallback used for confined opens.
  Every relative component must remain on the pinned root's mount, including
  same-device bind mounts; symlinks are never followed. Discovery and RAM-scratch
  attribution share per-root capability caches and check deadlines between
  component opens. Ancestor bindings are rechecked before returning
  a descriptor, and multi-component paths cannot request writable handles.
  Existing protection, active-reference, inode-identity and compression
  journal checks still gate mutation.
- **Source-install previews no longer build or replace binaries.**
  `sbh install --from-source --dry-run` now reports the source revision,
  prerequisites and destination before invoking any tools, including version
  probes that could cause rustup to download a toolchain. Human and JSON
  previews work for binary-only, service and automatic installation. Relative
  `--prefix` values are resolved against the invoking directory before Cargo
  enters its temporary checkout, so the installed binary survives checkout
  cleanup.
- **Green and Yellow passes hold every candidate idle less than 12 hours**
  (bd-i9uh), as v0.7.14 meant to. v0.7.14 withheld only the definite
  posterior floor there, so a candidate whose own posterior cleared the floor
  was still deleted: in a Yellow pass the controller's urgency can be near 1,
  and the pressure multiplier then saturates the posterior at the pattern's
  confidence. One host deleted over 1,200 targets idle under 12 hours in a
  day that way, among them a pooled rch target it rebuilt and deleted again.
  Below Orange, a candidate idle less than
  `scoring.definite_floor_maintenance_idle_hours` is now at most Review,
  whatever its posterior, and the decision ledger says
  `maintenance_idle_wait`. Orange and above, `sbh scan` and `sbh clean` are
  unchanged.
- **Live Cargo builds no longer hold every deletion under a hardened
  systemd unit** (Linux, bd-mun4). The Cargo configuration reader opened
  files only with `openat2(RESOLVE_NO_SYMLINKS)`. systemd's
  `RestrictSUIDSGID=` cannot inspect openat2's arguments, so its seccomp
  filter fails every openat2 with ENOSYS. Under that filter every existing
  `.cargo/config.toml` or manifest read as unavailable, and every live Cargo
  build with one held its whole deletion batch as "Cargo configuration
  observation incomplete". On one host that held 294 batches in a day, and
  the daemon deleted nothing. The reader now falls back, on ENOSYS or EPERM
  only, to walking the canonical path one component at a time with
  `O_NOFOLLOW`. A symlink, magic links included, is still refused at every
  step. The hold also names its first cause: the file and the error, never
  configuration or argument bytes.
- **Very wide directories retain their processing window across restarts**
  (bd-kf7k), within the bounded dispatch history. Fresh enumeration still
  checks all names for protection markers;
  a window advances only after its boundary child is received or explicitly
  skipped, so queued but unconsumed work keeps its turn. A stale window after
  directory shrink resets to zero and remains unfinished until revisited.
  Deep dispatch releases ancestor continuations when they would prevent a
  wider child from obtaining capacity, retaining their unfinished scopes and
  compact receipts. Buffered results no longer pin entire child-name pages.
  The v4 checkpoint continues to read original v1, v2 and v3 checkpoints.
- **Recursive scans retain child-dispatch priority across daemon restarts**
  (bd-kf7k). Bounded, byte-preserving next-child bookmarks now accompany root
  scheduling in the existing checkpoint. Fresh processes can continue into
  later nested branches while re-reading ancestors and applying current
  protections, exclusions, depth and filesystem boundaries. Only consumed
  results or explicit policy skips advance priority; canceled workers cannot
  change a later pass's settled checkpoint. Partial directory enumeration
  still requires a live daemon.
- **Finite pressure scans retain root scheduling across daemon restarts**
  (bd-kf7k). Only a recursive walk that actually starts spends a leading-root
  opportunity. Those opportunities now share the bounded, checksummed pre-scan
  checkpoint, preserving turns across interleaved mounts and forced pre-scans.
  Removed roots cannot reappear. Restarted daemons still discover changed
  ground afresh; cached approvals and barren
  subtree exclusions are not restored from disk.
- **Completed walker pages release their directory handles immediately.**
  Cached names and traversal progress remain reusable across finite scan
  slices, but reaching directory EOF no longer keeps an unnecessary handle
  open until cache expiry. Partially enumerated directories still retain their
  readers so the next slice can resume without skipping entries (bd-656i).
- **`sbh blame` refuses recycled process identities.** Process counters are
  now sampled with identity checks around the read and matched to the original
  process inventory. An exited process cannot inherit its replacement's writes
  or open files. Unavailable or changed identities and incomplete open-file
  sweeps are reported as partial attribution.
- **A routine maintenance pass the CPU budget defers is no longer lost**
  (bd-p18q). The monitor marks the maintenance pass as sent when it queues
  it and sends the next one a whole `maintenance_interval_secs` later. When
  the scanner found the CPU bucket short, or still owed duty-cycle idle time,
  it dropped the request, so the routine pass was lost for that interval. A
  fresh daemon lost more: the first tick charges the startup CPU to the
  bucket after queueing the request, a scanner that woke after that charge
  dropped it, and with no first pass there was no file-change event source
  to ask for another. The daemon then idled at about 1% CPU with nothing
  scanned (2 CPU-seconds in 152 s on a loaded worker). The scanner now holds
  a deferred maintenance request and runs it once the bucket and the duty
  cycle admit it, logging `maintenance pass waits for the CPU budget` once.
  A config reload discards it, since the reload's own pass covers the new
  roots.
- **A process exiting mid-sweep no longer makes the executable sweep
  incomplete** (Linux, bd-p18q). An exiting process loses its
  `/proc/PID/exe` link when it releases its memory, a moment before it
  becomes a zombie, while its state still reads as running. The executable
  sweep counted it as an uninspectable process, so the active-reference
  index came out incomplete and every candidate in the pass was held as
  "active-reference inspection did not cover every visible process". With
  four threads spawning short-lived processes on an rch worker, 23 of 300
  sweeps were incomplete. They now get the same bounded settle as an
  exiting build process's empty argv (re-checks after 2, 10 and 50 ms within
  the sweep deadline), and 0 of 300 were incomplete in the same wall time.
  A process still running after the settle, such as a group leader whose
  siblings run on, still holds the batch.
- **A large process whose exit outlasts that settle no longer holds the
  batch either** (Linux, bd-p18q). A big linker (`rust-lld`) can spend longer
  than the settle tearing down its memory after its `/proc/PID/exe` link is
  gone, and on a busy rch worker it still made about one sweep in 300-600
  incomplete. The kernel marks every thread in `do_exit` with `PF_EXITING`,
  and a thread with that flag never returns to user code. A process whose
  every thread carries it (or is a zombie) now counts as holding no
  executable. A process with any thread not proven exiting, an unreadable
  thread list, or more than 4096 threads still holds the batch.
- **A config reload wakes every idle mount, including one sampled a tick
  late** (bd-yh04). A reload drops every cached filesystem reading and re-probes them
  in the background, and a tick drives only the mounts it has a reading
  for. The reload's wake was spent on the first tick after it, so a mount
  whose fresh reading was still pending missed it. That mount stayed idle
  for its whole rescan backoff (90 s after one empty pass, longer after
  more), and a root the reload had just added went unscanned. Seen as a
  flaky `sighup_reload_scans_the_new_root_and_relogs_the_matrix` e2e. A
  wake (reload or SIGUSR1) is now held for each controlled mount until a
  tick that samples the mount delivers it.
- **Service queries wait briefly for a writer that outlives them.** The
  bounded `systemctl`/`busctl` queries that `sbh update` and rollback run
  before restarting the service refused any reply whose output pipe was still
  open when the query exited. Another thread of the same process that starts a command
  holds that pipe until its child execs, so a busy process could fail with
  "refusing a partial response". A query now waits up to one second, within
  its deadline, for every writer to close; a descendant that keeps the pipe
  open is still refused.

- **`sbh update` names a backup directory relocated to a missing target
  (bd-qovt).** When `~/.local/share/sbh/backups` (or a parent) is a symlink
  whose target is gone, the update stopped with a bare "File exists (os error
  17)" and the CLI silently stayed a release behind (trj, 2026-11-14). It now
  names the link and its missing target. As before, nothing is installed
  without a backup.
- **A budget-stopped scan of a huge tree keeps its progress** (bd-kf7k).
  - **The barren-directory hint cap now keeps the right directories.**
    Excluding a barren directory skips its whole subtree. The 50,000-entry
    cap was filled in hash order, so on a 1.87M-directory tree it kept an
    arbitrary subset of ~450,000 barren directories, and the next pass
    re-walked most of what the last one covered. It now keeps the topmost
    barren directories first, then shallower ones.
  - **Hints outlast a sweep.** They expired after 30 minutes, while such a
    sweep takes about four hours in 5 CPU-second slices, so the earliest
    lapsed before the walk reached its deep candidates. They now last six
    hours. A completed walk still clears them, file events still revoke them
    at once, and a hint can only delay discovery, never cause a deletion.
  - **Rebuilding watches no longer resets discovery.** A watch rebuild that
    only changed coverage threw away the barren hints. It no longer does.
    Queued changes from the replaced inotify backend are drained once the new
    watches are in place. Overflow, lost FSEvents history and fallback
    transitions still reset conservatively.
- **A reload that removes a root releases its directory handles**
  (bd-656i). The walker's read-ahead (up to 16 finished directory pages and
  4 paused readers) and the pre-scan's per-root enumeration session each
  hold an open directory for up to an hour of idleness. Nothing pruned them
  when a reload dropped a root, so `hdiutil detach` or `umount` of the
  unconfigured volume failed with EBUSY until the daemon restarted (on the
  test host, 15 directory fds stayed open under the removed root). The
  scanner now drops retained read-ahead outside the configured roots as soon
  as they change. Durable pre-scan progress is kept. A volume that is still
  configured is not covered: its idle handles still expire after up to an
  hour.
- **Restarting the control endpoint is no longer refused by its own
  released lease** (bd-skat). A child that another thread forks holds a copy
  of the lease's open file description, and with it the `flock`, until it
  execs. In a process that spawns children, a restarted server failed with
  EAGAIN in 2,523 of 3,000 attempts. The guard now unlocks the lease
  explicitly when it drops, and only in the process that acquired it. A new
  server also retries the lock for up to one second, which covers a
  previous owner that exited while one of its children sat between fork and
  exec.
- **A compressed file with one raw block left is no longer re-compressed
  every pass** (btrfs, bd-rxq5). Btrfs never compresses a non-inline range
  of one sector or less. A file whose size lies at most one sector past a
  128 KiB compression chunk (about 1 file in 32) keeps its last block raw
  after a complete compression. A transaction commit landing mid-defrag can
  also split such a block off any file. Inspection counted that block as
  raw, so the file stayed eligible: every later pass re-hashed it, rewrote
  the block, and journaled a run that saved nothing. Only raw allocations
  larger than one sector now count. A one-block reference into a larger raw
  allocation still counts, because it keeps the whole allocation alive.
- **A reload that changes what may be walked reopens discovery.**
  Barren-directory hints recorded under the old roots, exclusions,
  protections, depth limit, filesystem-boundary setting or scanner engine are
  dropped, so a target the old policy hid is found on the next pass. A reload
  that changes only scheduling keeps the hints and their original lifetime.
  An explicitly requested full scan ignores the hints; automatic RAM and
  inode relief keeps its bounded progress.
- **Work queued before a reload acts only under the policy that admitted it.**
  Each scan request carries the scanner policy it was admitted under through
  dispatch and deletion. A request or candidate batch that a reload made
  obsolete is dropped before policy evaluation instead of acting under rules
  that no longer hold, and the admission is checked again around the
  pre-deletion probes. Reloads that change only scheduling keep queued work.
- **Finishing one scope no longer erases another root's discovery progress**
  (bd-kf7k). Barren hints were retired whenever a pass completed. Now only a
  scope with proven recursive coverage retires them, so a small root, a
  catalog probe or a byte-target pass that finishes no longer restarts a large
  root's unfinished walk.
- **RAM-scratch attribution works under `RestrictSUIDSGID=`** (Linux,
  bd-mun4 follow-up). The report-only attribution of tmpfs scratch opened
  every entry with `openat2` and had no fallback, so under that filter it
  attributed nothing. It now falls back, on ENOSYS or EPERM, to opening one
  component at a time with `O_NOFOLLOW`, and refuses any step that leaves the
  root's mount, bind mounts of the same device included. Metadata opens stay
  `O_PATH`, so a FIFO or a symlink is observed but never read or followed.
- **Predictive alerts and cleanup act per mount, on that mount's own
  forecast.** An alert now reports the mount's own time to full and
  confidence. Before, it printed the worst filesystem's time to Red as "disk
  full", so a host sitting at the Red line logged "Predicted disk full in 0m"
  at Critical with tens of GB free. Cooldown and escalation are kept per
  mount, and an alert that no channel accepted is retried on the next tick
  instead of waiting out the five-minute cooldown. A Green predictive scan
  needs a cleanup-authorizing action with current evidence on its mount and
  scans only that mount's roots; an early warning no longer authorizes one.
  Ballast is released only for that mount's current imminent danger, and the
  shared score floor is no longer relaxed for unrelated queued batches.
- **The median runway cross-check uses measured free space.** It was rebuilt
  from the conformally shortened EWMA forecast, so a transient burst could
  corroborate itself: 200 GiB at a 50 MiB/s median read as two-minute
  imminent danger against a 68-minute baseline. It now divides the observed
  free bytes by the median rate.

## v0.7.14 **[release]**

Compare: [`v0.7.13...v0.7.14`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.13...v0.7.14)

Fixes from the v0.7.13 fleet rollout and its first native macOS test run.
Green and Yellow passes no longer delete a build target idle less than 12
hours (bd-i9uh). A stalled filesystem no longer stalls pressure control, and
ballast status counts only the reserve observed on disk (#41). Reinstalling
keeps the operator's configuration (#42), `sbh status` names a service that
runs a different config (bd-bx6j), and on macOS control-socket replies longer
than 4 KiB are read in full.

Upgrade note: `scoring.definite_floor_maintenance_idle_hours` is a new key.
Releases before it reject a config that sets it, so set it only once every
host runs a version that has it.

### Fixed

- **macOS: control-socket replies longer than 4 KiB are read in full.**
  The daemon writes its reply and closes. The client renewed its per-read
  timeout before each read, and macOS refuses that `setsockopt` with EINVAL
  once the peer has closed. Any reply needing a second read failed with
  "Invalid argument", so `sbh status` fell back to the state file once the
  reserve observations made its reply larger than one read. Linux was
  unaffected; macOS now matches it (a closed socket drains, then reports EOF).

- **Rollback previews are read-only on macOS as well as Linux.**
  `sbh update --rollback --dry-run` and `--rollback --check` now share the
  same preview transaction on every platform instead of reaching a fallback
  that replaced the executable. An applied rollback activates the selected
  loaded service using the updater's existing systemd or launchd scope rules.
  If activation fails after restoration, the report retains `applied: true`
  and reports the failure; previews leave the executable and services alone.

- **RAM and inode relief no longer inspect every root on the pressure thread.**
  Building a resource-specific cleanup request used to canonicalize and stat
  every configured scan root synchronously, so an unrelated stalled filesystem
  could stop pressure monitoring and watchdog progress during swap or inode
  exhaustion. Requests now consume completed, fresh observations from the
  existing bounded filesystem workers. Directory identity and canonical path
  are checked around each observation; unknown or replaced roots grant no
  cleanup authority, and the executor still revalidates scope before mutation.

- **A compression safety stop now stops the whole daemon pass (bd-rxq5).**
  An incomplete or unverified rewrite, failed durable journal, or failed I/O
  priority restoration previously stopped only the current root; the daemon
  could then start rewriting a different root. Executor stops now propagate
  across every selected root, including failures after the last selected file.
  Unvisited files and roots keep their continuation, while ordinary checked
  skips and failures before mutation still allow healthy roots to progress.
  Discovery binds each root's admission to the directory the pressure probe
  observed: a root replaced or remounted in between gets no admission and
  cannot move its saved continuation, while unchanged roots proceed. An
  unreadable entry no longer starves its later siblings, and a traversal
  that ends on unreadable entries wraps so earlier ones are retried.

- **A Green or Yellow pass no longer deletes a build target in use today
  (bd-i9uh).** The definite-artifact fast lane (`posterior_floor_definite`)
  made any definite artifact past `min_file_age_minutes` (30) deletable at
  Green. trj decided DELETE on a 76 GB shared cargo target written 45 minutes
  earlier on a disk 70% full, and csd deleted a shared `cargo-target` at 35
  minutes idle on two days running; it was rebuilt each time. In a Green or
  Yellow daemon pass the floor now applies only to a candidate idle for
  `scoring.definite_floor_maintenance_idle_hours` (default 12, rch's per-job
  idle floor; 0 turns it off; env
  `SBH_SCORING_DEFINITE_FLOOR_MAINTENANCE_IDLE_HOURS`). The pass's pressure
  level decides, not its urgency. Orange and above, and an operator's own
  `sbh scan` or `sbh clean`, still apply the floor at any age past the minimum.
  A withheld floor shows in the decision summary as
  `posterior_floor_withheld=idle <N>m below <H>h`.

- **The priority pre-scan no longer follows directory symlinks out of its
  roots.** It classified a symlinked directory as a directory at depths 1-3.
  On trj a symlink under `/data/tmp/rch` to a source checkout outside every
  root got that checkout's `.rch-target` nominated, and only the unit's sandbox
  stopped the deletion. Without `scanner.follow_symlinks` the pre-scan now
  treats only real directories as directories, as the walker always did.

- **A repeated Delete verdict is recorded once, and again when it executes
  (bd-jl92).** A Delete that executor gates held back was written to
  `decision_log` on every pass until it ran: fmd wrote 45,614 rows in 24 hours,
  and its database sat at the size cap with about 8 days of history instead of
  30. Delete verdicts now dedupe like any other verdict (one row per artifact
  version and verdict per 24 hours), and the executor records the verdict it
  carried out as a `DecisionExecuted` event, so `sbh explain --id` still shows
  the evidence each deletion ran on.

- **Time-to-full forecasts are linear (bd-hosd).** The projection
  extrapolated a noisy acceleration term, so under build traffic it swung
  between "full in minutes" and "never fills", and fleet daemons logged
  "Predicted disk full in ~20m" 100-280 times a day on hosts with flat free
  space. It is now distance over the smoothed rate. On hz4, which filled at
  24 MB/s with 72 minutes to full, forecasts under 30 minutes fell from 45 of
  111 samples to 3.

- **A stalled filesystem no longer stalls pressure control.** Capacity, inode,
  RAM-classification and mount-ownership probes run on bounded workers, and
  pressure handling, discovery and the RAM log mirror act only on completed
  observations. Missing or stale evidence cannot authorize automatic
  maintenance or widen the scan scope, and a SIGUSR1 scan stays pending until
  every requested root has evidence. The macOS Full Disk Access checks,
  startup and reload discovery, and writable-recovery probes also moved off
  the pressure loop; initial ballast provisioning waits for a complete,
  current plan. Discovery at startup or reload and filesystem mutations still
  include synchronous steps.

- **Ballast status reports the reserve that is actually on disk (#41).**
  `sbh status` (human and JSON), the Prometheus metrics, both cockpit views
  and `sbh doctor` count a reserve as available only from a fresh inventory
  observation of that pool. Missing, unreadable, stale or stopped inventory
  shows as unknown instead of the allocator's bookkeeping, and unknown metric
  values are omitted rather than reported as zero. Exhausted and depleted
  reserves are reported per volume and raise a `ballast_reserve_changed`
  notification once per transition; doctor fails on an exhausted or critical
  reserve and warns on a depleted or unknown one. A reload keeps a pending
  observation's original deadline, so a pool whose inventory I/O hangs cannot
  stay silent through reloads. Release, refill and pressure rules are
  unchanged. Status JSON fields that can be null are documented.

- **Emergency cleanup asks before it drains quarantine, and `sbh clean` plans
  each filesystem on its own.** Emergency mode emptied quarantine before its
  confirmation prompt; it now needs authorization first, and interactive
  consent covers only the entries shown. `clean` planned every filesystem
  against the first root's space target and risk budget; each physical
  filesystem now gets its own plan, aliases of one filesystem share a budget,
  and APFS volumes are told apart even when their device numbers match. A
  filesystem whose ownership or capacity cannot be observed is refused rather
  than planned, and target-driven execution pauses while capacity is
  unavailable.

- **rch idle floors count activity at the cache root.** Removing or renaming
  a direct child of an rch pool, per-job target or project Go cache now
  counts as activity for the pooled and learned repeat-deletion idle windows.
  A root that is missing, not a real directory, or has an unreadable
  timestamp is held.

- **Reinstalling keeps the operator's configuration (#42).** An unattended
  reinstall leaves an existing config byte for byte, comments and unknown
  keys included. Interactive answers merge into it, an invalid or unreadable
  config is refused, and the config is written only after the install
  preflight passes. Explicit ballast count, size and directory overrides now
  reach the report, the saved config and provisioning alike. A zero ballast
  count is refused with a pointer to `auto_provision = false`, which is now
  honored.

- **Homebrew installs reuse the Homebrew binary, and automatic scan roots stay
  in temp directories.** On macOS the launchd service is registered against
  the running Homebrew keg's stable `opt` link instead of a second,
  separately managed copy; a missing, retargeted, non-executable or untrusted
  link is refused. Newly generated automatic scan roots are limited to the
  platform's existing temp directories, never a home directory, one of its
  ancestors or a root alias. Existing configs and interactive choices are
  kept, and automatic setup is refused when no safe root exists.

- **`sbh status` and `sbh doctor` say when the installed service runs another
  config (bd-bx6j).** On nine fleet workers the system unit starts the daemon
  with `--config /root/.config/sbh/config.toml`, while a non-root `sbh status`
  loads `/etc/sbh/config.toml`. It reported the running daemon as stopped and
  its ballast as empty, and its service-scope check passed. That check now
  reads the `--config` of the unit's effective `ExecStart=`; when it names a
  different file, the check warns with both paths and the command that shows
  the service's own view (`sudo sbh --config <path> status`). A specifier,
  variable or quoted value is not compared.

## v0.7.13 **[release]**

Compare: [`v0.7.12...v0.7.13`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.12...v0.7.13)

Fixes from the v0.7.12 fleet rollout. Automatic cleanup, quarantine purges,
compression and log truncation re-check live pressure and permission at each
irreversible step instead of trusting an older scan. Slow discovery,
quarantine, staging and notification I/O no longer stalls the pressure monitor.
Inode and swap pressure are tracked as resources of their own and can start
bounded reclaim. The daemon learns from cleanup done by other processes.
`sbh doctor` and `sbh status` report missing service write grants and name the
directory tree that is growing.

Upgrade note: configuration validation is stricter. A config whose thresholds
leave no reachable Green recovery boundary (for example `green_min_free_pct`
of 99 or more with the default 1.0 hysteresis), or whose enabled prediction
horizons are not finite, is now rejected when it loads, and the daemon will
not start on it. After installing, run the new binary's `sbh config validate`
on any host with a hand-edited config.

### Fixed

- **`sbh check` says when it could not load the configuration.** `check`
  gates builds, so a config it cannot load still does not fail the check. It
  used to fall back to the default thresholds silently, so a rejected file
  looked the same as no file at all. It now prints `sbh: warning: configuration
  not loaded (<error>); check uses the default thresholds` on stderr. The exit
  code still reflects pressure only, and a path that cannot be stat'ed is still
  exit 2.

- **Predictive warnings mature against their own filesystem and deadline.**
  A future warning no longer becomes a false alarm on the tick that issues it.
  Each filesystem tracks one fixed forecast window using later native samples;
  unrelated mounts cannot change its confidence floor. Cleanup, recovery,
  missing observations and changed filesystem/configuration evidence leave
  uncertain windows unscored, while fresh inactive observations let old
  confidence penalties age out. Compression, target-only submission, staging
  and mutating quarantine passes retain intervention evidence across samples,
  including brief passes and the first observation after active work finishes.

- **Cleanup excludes confirmed unwritable surfaces before planning.** The
  scanner no longer lets a sandbox-denied target satisfy the byte goal or
  crowd out a writable alternative. Queued batches renew this read-only
  admission before Canary policy evaluation. Namespace read-only binds and
  parent permission denials are summarized separately; genuine filesystem
  failures still reach the executor's recovery handling. Protection is resolved
  across the full path/identity graph before access filtering removes evidence.

- **Doctor and status expose missing installed service write grants.**
  The service scope check compares configured cleanup roots, enabled reserve
  paths and visible catalog roots with literal `ReadWritePaths` grants. Human
  and JSON output identify the unit and selected configuration. Unreadable or
  malformed units, unsupported namespaces and unexpanded root patterns remain
  unknown; installed-file coverage is never presented as live write access.
  A configuration load error preserves the independent installed-unit findings
  and reports write scope as unknown without comparing fallback defaults.

- **Saturated scan queues preserve emergency work and fair mount turns.**
  Frequent special-location alerts can no longer discard queued Critical
  recovery, operator scans or configuration updates. Automatic refreshes
  preserve their scope and queue position; distinct byte, inode and swap
  allowances stay separate. Equally pressured mounts that could not enqueue
  run ahead of repeatedly admitted peers, and rejected catalog requests keep
  their scan epoch due for retry.

- **Special-only mounts learn their own time-to-full horizon.** A tmpfs such
  as `/dev/shm` no longer receives a permanent zero write rate merely because
  it is outside the main scanner roots. Independent rate histories use actual
  observation times and reset on mount changes, invalid capacity, missed reads
  or long gaps. Fresh sample-bound mount priors survive pressure dispatch,
  while failed sampling ticks discard them. Recovery clears the consumption
  signal without widening cleanup scope or releasing disk ballast.

- **Automatic log truncation renews each file's own pressure evidence.**
  A young log no longer loses its retention window because a queued scan
  captured low free space or a different filesystem filled up. The daemon
  checks local capacity and renews it on the verified open descriptor before
  truncation, then checks live policy again. Recovered or unavailable pressure
  preserves the age rule; age-qualified maintenance remains available.

- **Cleanup renews live permission after its final recursive inspection.**
  A policy demotion, dry-run change, shutdown, or recovered free-space goal
  can now hold a candidate after the executor finishes inspecting its
  contents. Both unlink and quarantine retain their final protection,
  lease, scope and identity checks after renewal. Refused work receives
  no success receipt, reclaimed-byte credit, or transient-policy backoff.

- **Interrupted child dispatch preserves useful discovery across slices.**
  Name-only daemon walks give interrupted pages resumable child turns while
  ordinary scans retain parallel dispatch. Scheduling priority advances when
  the consumer receives a real result, including progress below nested
  parents; queued and unconsumed work remains unfinished. Short scans avoid
  repeatedly returning the same parent before reaching its children.

- **Quarantine maintenance renews live removal permission.** TTL and size-cap
  cleanup now stop when mode, dry-run, shutdown or ordinary-cleanup holds revoke
  the admitted sweep. Permission is renewed after durable preparation and
  within large payloads; an expiry hold cannot fall through to a new cap phase.
  Remaining data stays recoverable without a failure cooldown or removal credit.

- **Config reload publishes worker restrictions before ballast discovery.**
  New dry-run, protection, batch and policy settings now reach workers, and
  queued operator scans are revoked, before mount or ballast inventory I/O can
  block. A failed rediscovery retains pools under the new configuration.
  Library notifications also build independently of the optional CLI.

- **Large deep directories retain enumeration across finite daemon scans.**
  Unix name-only, no-follow walks preserve bounded partial reads and parent
  listings, so a canceled pass can reach descendants on later slices. Reuse
  renews directory identity, protection markers, cache tags and traversal
  policy. Reaching the name cap no longer dispatches children before proving
  the listing contains no protection marker.

- **Compression renews permission at every raw-range rewrite boundary.** A
  stop or expired file allowance during process or extent inspection now
  refuses the next mutation. Scope, dry-run and kill-switch reloads revoke
  running work before ballast rediscovery can block, and restoring settings
  cannot revive an old worker. Pre-write refusals retain their unattempted
  outcome; an already admitted range keeps its bounded finish allowance.

- **Inode and swap relief drain eligible quarantine before new cleanup.**
  Resource pressure now reaches the existing scoped quarantine drain, renews
  live shortage and original-path protection, and shares its finite allowance
  with the following scan. Yellow remains inventory-only; inode relief no
  longer waits for compression, which cannot free inodes.

- **Directory preparation obeys the daemon's live scan budget.** The priority
  pre-scan now checks CPU, wall time and shutdown between enumeration chunks,
  retains unfinished reads for later passes, and delivers prepared names
  lazily. Scoped scans explicitly share read-ahead without advancing the
  configured roots' completed-work cursor. Enumeration can yield its CPU
  share to recursive discovery without losing the names it already read.

- **Long-running daemons age out stale regret evidence.** Category calibration
  now uses the same inclusive thirty-day observation window as startup and
  manual scoring. Evidence expires at its original timestamp, so a sparse old
  regret cannot hold a cache category indefinitely. Ordered count buckets keep
  expiry proportional to the evidence that actually expires. Existing category
  suspension deadlines and live sequential alarms survive expiry and replay.

- **Automatic resource relief preserves shallow-scan progress.** Forced inode
  and RAM reclamation requests keep the persisted pre-scan cursor instead of
  repeatedly restarting at the first page. This lets restricted discovery
  reach later projects while memory remains scarce. An explicit unscoped
  operator reconciliation still restarts the sweep as requested.

- **Automatic scans obey live memory-pressure discovery limits.** A
  `DefiniteOnly` posture keeps bounded artifact pre-scans, indexed candidates,
  and catalog probes available while holding general recursive discovery.
  `Skip` admits no automatic pass. Restrictive transitions cancel an active
  recursive walk, preserve unfinished event coverage, and report a partial
  pass so unseen roots are not parked as empty. Explicit operator scans keep
  their existing reconciliation scope.

- **Live CLI scoring remembers previous cleanup outcomes.** `scan`, `clean`,
  `explain --why-not`, and scan comparisons now load the same read-only history
  as daemon startup. Recent completed removals increase warm-cache idle windows,
  and regret outcomes adjust category calibration. Receipt/outcome pairs count
  once, their seven-day and thirty-day windows remain independent, and missing,
  corrupt, or older ledgers do not trigger schema writes during inspection.
  Runtime category suspensions remain local to the running daemon.

- **Manual cleanup records successful mutations for future decisions.** Both
  automatic and interactive cleanup now persist the daemon's receipt format
  synchronously after each successful removal. Quarantine moves remain marked
  reversible, while previews, refusals, and failed removals never become success
  history. Receipt failures warn without misreporting a completed deletion.
  Emergency recovery keeps its zero-write logging path.

- **Queued pressure-driven deletions stop when their filesystem reaches its
  Green goal.** The executor checks current candidate-local filesystem stats
  against live volume-aware thresholds before planning and before each removal.
  Missing, invalid, or read-only evidence holds the work. Intermediate recovery
  remains eligible to finish the Green target, while Green maintenance and
  dedicated RAM, inode, and operator scan-now admission keep their existing
  behavior. Live scope and mode checks run again after the filesystem probe.

- **Prediction settings cannot panic the mount controller or trap pressure in a
  permanent recovery state.** Enabled horizons must stay finite in seconds,
  the action horizon must fit a duration, and burst confidence must be a valid
  probability. Disabled prediction leaves inactive settings inert, including
  non-finite values, while ordinary pressure relief remains active. Byte-pressure
  hysteresis must leave a reachable Green recovery boundary.

- **Forecasts and cleanup goals honor each volume's absolute byte thresholds.**
  The rate estimator and calibration guard now use the same effective boundary
  as the pressure controller, and cleanup requests target the effective Green
  goal instead of the raw percentage. Reaching a forecast boundary publishes
  zero seconds of remaining runway. A changed boundary discards pending
  calibration outcomes, and an already satisfied cleanup goal remains a zero
  byte budget instead of becoming an unlimited request.

- **Large btrfs walks limit competing directory work per device.** CLI and
  daemon scans now admit one directory task at a time on each detected btrfs
  device while keeping other devices and filesystems available to the worker
  pool. Deferred work waits outside the ready queue. Opaque candidate sizing
  uses the same admission, queued identities are rechecked before traversal,
  and cancellation retains both ready and deferred unfinished paths. The live
  constants report exposes the device limit (bd-gh0x).

- **Recovery can resume on writable mounts without a ballast pool.** The
  daemon probes existing configured roots, eligible opted-in catalog surfaces,
  and nested mounts already authorized by cross-device traversal. It no longer
  creates an implicit mount-root `.sbh` directory or truncates a fixed `probe`
  file. Each probe uses an exclusive private workspace, verifies mount and
  directory identities and read-only state, syncs its write, and removes only
  its own unchanged entries. Current exclusions and protection markers still
  apply. Probing a catalog artifact updates its directory timestamp, so that
  artifact must observe its normal idle window before reclamation.

- **Automatic privileged installs register a system service.** Running
  `sudo sbh install --auto` now selects systemd system scope or a launchd
  LaunchDaemon, with the corresponding configuration and data paths. Explicit
  service and scope choices remain authoritative in automatic and guided
  installs, and explicit configuration destinations are preserved. A non-root
  user-service installation explains that scanner reclamation is unavailable
  with incomplete process visibility, in both human and JSON summaries, and
  gives the command for a system installation. Process-coverage safeguards
  remain unchanged
  ([#27](https://github.com/Dicklesworthstone/storage_ballast_helper/issues/27)).

- **Recreated shared Go caches no longer return to a short deletion cycle.**
  Structurally recognized build and module caches outside rch now share its
  exact-path deletion history. Each repeat doubles the minimum idle window,
  capped at one week without shortening a longer configured minimum. Fresh
  descendant writes hold the cache even under Critical pressure, and clean
  or unknown outcomes still restore that history after a daemon restart.
  First deletions and unrelated cache paths keep their existing behavior
  (bd-tz67).

- **A tmpfs hidden under another mount is unknown, not counted as the mount
  above it.** `sbh check --ram-scratch` and the daemon's RAM-scratch observer
  now read `/proc/self/mountinfo` and measure a tmpfs only through a path that
  reaches its own device. A tmpfs stacked under a second tmpfs on the same
  mount point used to be measured through the upper one and dropped as its
  alias: its memory went uncounted in a report that said `complete=true`. It
  is now reported as covered and the report is incomplete (exit 4). A covered
  copy of a filesystem measured through another path is an alias: nothing is
  missing, and it is not listed under `mounts`, because its path reaches
  another filesystem and top-entry attribution could not read it.
  ([#40](https://github.com/Dicklesworthstone/storage_ballast_helper/issues/40))

### Added

- **`sbh status` names the directory tree that is growing.** A mount that
  stays at Red or Critical while reclaim falls behind gets an hourly SBH-2007
  report of its largest directories. On build hosts that report named a home
  directory or a project root, which says where to look but not what to move,
  and it reached only the journal and the activity log. The report now descends
  into the largest directory and names the five largest entries inside it,
  going down at most two levels while one entry holds at least half of its
  parent. Each level is a bounded probe on the mount's own device. `sbh status`
  shows the latest report per mount from the last 3 hours in a "Space
  Attribution" section (`space_reports` in `--json`). The sizes say where the
  bytes are; they never authorize a deletion (bd-6qw4).

- **Running daemons learn from cleanup performed by other processes.** The
  scanner polls persisted receipts and outcomes while idle and at bounded
  checkpoints during long scans, updating warm-cache backoff and regret
  calibration without a restart. New alarms reach the executor's category
  guard while the current pass retains its scoring snapshot. Each refresh
  reads at most two pages of 256 raw rows per table through a read-only
  connection with a short lock timeout. Persisted writer identities prevent
  the daemon's own asynchronous log records from duplicating its live evidence.
  Startup uses a consistent history snapshot; database replacement, sequence
  resets, and history-path reloads resume bounded reconciliation while retaining
  existing evidence and active suspension deadlines. Copied history preserves
  real duplicate occurrences, receipt/outcome pairs count once, and historical
  replay does not restart served alarms. Older ledgers remain readable without
  migration; writable opens add provenance columns transactionally.

- **Finite inode pressure can reclaim eligible artifacts despite ample free
  bytes.** Linux monitors available inodes independently, using validated
  `[pressure.inodes]` thresholds and recovery hysteresis. Inode-driven passes
  stay on the sampled device and configured roots, accept only definite
  nonzero-byte artifacts, share a finite successful-removal allowance, and
  renew inode availability before each unlink. Recovered, unavailable, or
  changed evidence stops queued cleanup. Compression, log truncation,
  quarantine renames, and unrelated-device fallback do not stand in for inode
  relief. Existing policy, age, identity, process-reference, and protection
  gates still apply. `sbh check` fails on Orange-or-worse inode pressure even
  when its byte check passes; status, JSON, and Prometheus expose independent
  inode evidence without changing byte counts or forecasts. A final state-file
  `ENOSPC` backed by fresh severe inode pressure on that filesystem preserves
  the current policy mode so authorized recovery is not stopped by its own
  persistence failure.

- **The live daemon accepts scoped scan requests.** `sbh daemon scan-now
  PATH... [--force]` reconciles selected directories inside the current
  configured roots. A bounded operator queue retains accepted requests across
  pacing and ordinary scan-queue replacement. Requests spanning multiple
  mounts use separate physical pressure observations. Root aliases, directory
  identities, exclusions, and protection are renewed before scanning and
  mutation; invalid or revoked scopes cannot expand cleanup authority.
  `--force` bypasses pacing, while all deletion safeguards remain active.
  The existing no-path command keeps its immediate full-root behavior.

- **Low swap can trigger bounded reclaim on otherwise Green tmpfs mounts.**
  Linux mounts on existing scanner roots now evaluate swap headroom separately
  from their nominal filesystem capacity. Below 10% free swap, a worse backing
  level schedules definite artifacts with a shared per-pass byte target. Fresh
  pre-deletion checks stop work on recovery or missing evidence; same-device
  checks prevent cross-device fallback from reaching unrelated disk caches.
  Filesystem counters stay truthful and `sbh status` explains the backing
  pressure. Existing deletion guards, observe mode and dry-run remain in force
  (bd-paeg).

- **Missing RAM-scratch evidence says why.** Reports gain `issue_details`, one
  per `issues` entry, with a stable `kind` (`mount_covered`,
  `mount_not_addressable`, `mount_vanished`, `mount_replaced`,
  `permission_denied`, and others), the kernel mount ID, the errno, and for a
  covered mount the mount that covers it. A mount listed in the mount table
  whose path ends under a later bind mount was a bare `No such file or
  directory`; it is now `mount_covered` with the covering mount's ID, path and
  type. Activity records carry `issue_kinds`. Completeness semantics are
  unchanged: none of these is treated as healthy. See `docs/ram-scratch.md`.
  ([#40](https://github.com/Dicklesworthstone/storage_ballast_helper/issues/40))

## v0.7.12 **[release]**

Compare: [`v0.7.11...v0.7.12`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.11...v0.7.12)

Fixes found while v0.7.11 rolled out across the fleet. sbh stops deleting the
same rch warm cache over and over. The macOS target-only tier works with the
scratch-root exclusion that Macs actually deploy. `sbh check --agent-scratch`
can label a session idle. A slow cgroup read no longer drops the memory level
to Unknown. The size-cap trim deletes rows oldest first.

### Fixed

- **An rch warm cache that sbh keeps deleting is held longer each time.**
  From Orange urgency up, an idle rch target pool or `.rch-go` cache becomes
  reclaimable after 1 hour (per-job dirs after 30 minutes). hz3 deleted one
  frankenterm release pool three times in three days, each time at about 1 h
  idle, and rch rebuilt it 20-29 minutes later every time: one cold rebuild per
  cycle, and no space freed for long. The repeat-deletion dampener cannot stop
  this, because it stands aside at Red and Critical, where those workers sit.
  Now each earlier deletion of the same path within the last 7 days doubles that
  path's pressure idle floor, up to rch's own floor (168 h pooled, 12 h
  per-job). Other paths are unaffected. The daemon counts deletions as it makes
  them, and on start it reads them from the regret ledger's outcomes. `sbh
  explain` scores at zero urgency, where this floor never applies (bd-tz67).

- **`sbh check --agent-scratch` can now label a real session idle.** Any
  symlink inside a session used to make its tree age unknown. Claude Code
  records each background task as a `tasks/<id>.output` symlink (two css
  sessions held 475 and 887), so on css, even as root, 0 of 40 sessions were
  idle, including sessions whose transcripts had been idle for 10 days. A link now counts by its own
  timestamps and is listed as a caveat. Its target was never followed, and
  removing the session would not touch it. A session dir that is itself a
  symlink is reported as "session symlink not inspected" instead of
  `Not a directory (os error 20)`. On css these were 16 relocation stubs
  pointing into an archive (bd-jnp9).

- **The memory level no longer blips to Unknown when one service-local PSI read
  is slow.** The cgroup observation has a 100 ms budget. Under heavy load, a
  read that missed it turned a healthy Normal into Unknown for one sample: 9
  times an hour on trj (load 141) and 5 on yto and vmi1227854. Unknown counts
  as Warn, so each blip briefly narrowed the scan. The live subscription now
  keeps the last successful local read for up to 30 s when a read fails. A
  failure that lasts longer still reads as Unknown, and a carried positive stall
  still raises the level (bd-krwm, follow-up to bd-90af).

- **The macOS target-only tier now works when the scratch root itself is
  excluded.** Operators list the agent scratch root (`/private/tmp/claude-501`)
  in `scanner.excluded_paths` so the main scanner never walks it. The tier
  honored that entry too, so on such a Mac it logged
  `root=/private/tmp/claude-501 target dirs=0` while cargo target dirs sat in
  session scratchpads. That is the exact setup `target_only_roots` exists for. An
  `excluded_paths` entry naming the root itself now applies only to the main
  scanner, at discovery and at the executor's last check. An excluded ancestor
  of the root, and an entry inside it, still exclude (bd-232u).

- **The size-cap trim deletes rows in time order.** v0.7.11 trimmed each
  table in windows of 5,000 ids. Review found two flaws in that, neither seen
  on a host. Rows stamped while the clock ran ahead stayed at the low end of
  their table and anchored its window there: after the first batch, a batch
  took only one row from that table, and when such rows filled a whole window,
  the other trimmed tables were emptied first. And once every trimmed table
  held fewer than 5,000 ids, one batch deleted all their rows, though the
  512 MiB target stops a trim long before that in practice. Each batch now
  looks up, through each table's time index, that table's 5,000th-oldest time,
  or the end of its oldest half when a full batch would empty it, and deletes
  every trimmed row up to the earliest of those times. Rows leave oldest first
  whatever order they were written in, and every table keeps the same recent
  window.

## v0.7.11 **[release]**

Compare: [`v0.7.9...v0.7.11`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.9...v0.7.11)

This is the first published release since v0.7.9. v0.7.10 was tagged and
canaried but never published, so the changes listed under it ship here as
well. Most of this release comes from rch build workers that sat at 96-99%
full while sbh kept the space it should have freed:
- the daemon now prunes idle rch staging trees through rch itself;
- rch's per-project Go caches are recognized, and held only while the
  project is in use;
- the activity database is capped at 768 MiB;
- the scan walk no longer stats every file.

### Added

- **The daemon prunes idle rch staging trees through rch itself.** An rch
  worker keeps a source copy of every project it builds under
  `transfer.remote_base`. sbh rightly keeps project source, so on 2026-11-02
  about 140 GB of these trees, idle for days, sat on workers at 96-99% full
  with their ballast spent, until an operator ran `rch cache clean` by hand.
  They refilled within hours. While a base in `scanner.rch_staging_bases`
  (Linux default `/data/tmp/rch`) is on a mount at Orange or worse, the
  Enforce-mode daemon now asks rch which trees have been idle for 72/48/24
  hours (Orange/Red/Critical). It checks each one for `.sbh-protect` markers
  (above it and at any depth inside), `protected_paths`, `excluded_paths`,
  source trees and processes using it, and has rch prune only the project
  directories whose every tree passes. The `rch` binary it runs must be owned
  by root or the daemon's user, together with every directory above it, and
  be writable by no one else.

- **macOS notifications enter unified logging under the `sbh` process**
  (bd-z1nm). The journal channel uses Apple's public logging API with subsystem
  `org.storage-ballast-helper.sbh`, category `notifications`, and structured
  event/level fields. Native messages are bounded and UTF-8 safe; the full
  stderr summary remains an independent fallback. Existing thresholds,
  notification rate limits, and desktop opt-in settings remain in effect.
- **Read-only agent-session scratch inventory** (bd-jnp9).
  `sbh check --agent-scratch [PATH]` discovers Claude session trees, reports
  logical and allocated sizes separately, and combines tree/transcript ages
  with live cwd, open-file and mapped-file evidence. Only complete observations
  meeting `--min-idle-days` (7 by default) qualify as idle; active, recent and
  uncertain sessions remain visible. Traversal is bounded, does not follow
  descendant symlinks or cross filesystems, and reports protection markers.
  JSON uses `sbh.agent_scratch.v1`; incomplete reports exit 4. This is an
  operator inventory, with no retention policy, deletion, or promised reclaim
  from shared/reflinked blocks.

### Changed

- **The activity database stays under 768 MiB.** The 30-day retention never
  bounded the file. One Mac's daemon wrote about 1.2M decisions a day, and
  its `activity.sqlite3` reached 28 GB. The logger now checks the size at
  startup and every minute. Past 768 MiB it deletes the oldest rows of every
  table except `ballast_inventory`, up to one shared cutoff so the tables keep
  the same recent window, and stops at 512 MiB. The work runs in 500 ms
  slices and is skipped while the daemon stops. The regret ledger
  (`decision_outcome`) is one of the trimmed tables. On a host whose database
  is over the cap, regret calibration therefore remembers less than its 30-day
  window.

- **`sbh explain --why-not --counterfactual` names the pressure that lifts an
  rch idle floor.** It used to report every veto as a hard rail. A pool or Go
  cache that the rch floors hold at Green but release at urgency 0.70 now gets
  a pressure counterfactual with the urgency that flips it.

- **Compression audit history has a bounded admission budget** (bd-rxq5).
  Each apply pass reserves its full 32 MiB journal allowance within a 1 GiB,
  4,096-file store budget. A directory lock serializes cooperating writers;
  existing live journals, unsafe entries, capacity exhaustion, and incomplete
  inspections refuse a new run before mutation. Logical and allocated bytes
  both count. All history is preserved; the operator can archive reviewed
  completed journals before retrying.
- **Ordinary `sbh check PATH` surfaces RAM-scratch pressure** (bd-paeg).
  Linux tmpfs/ramfs targets now require a fresh, bounded host assessment after
  filesystem space checks pass. A complete RAM-scratch warning exits 1;
  incomplete evidence exits 4 instead of reporting success. JSON includes the
  assessment. Disk-backed checks avoid this collection, and no cleanup or
  relocation policy changes.
- **Lossless compression gets a bounded first chance before daemon cleanup**
  (bd-rxq5). Eligible btrfs filesystems at Yellow/Orange defer pressure scans,
  already queued deletions, and quarantine purges until the first compression
  pass finishes or its discovery-plus-apply deadline expires. Red/Critical
  pressure, including a known device alias's escalation, bypasses the wait.
  Emergency cleanup is dispatched before new compression-root probes; repeated
  passes cannot keep renewing a hold.
- **The executor drops candidates with nothing to reclaim before the policy
  engine.** The planner never chooses an item that frees no bytes, yet each pass
  evaluated them and recorded an approved delete that was never executed: on
  ts2, 99 hardlinked bun trees were "approved 99/99 ... planner chose none"
  pass after pass, which kept the decision ledger growing even with the
  bd-jl92 dedupe (every decision that may delete is always recorded). They are
  now dropped first and counted in one activity line at most every 10
  minutes. No deletion changes: such items were never chosen.
- **The evidence ledger records a repeated verdict that deletes nothing once
  a day, not on every scan pass** (bd-jl92). Every candidate is re-evaluated
  each pass, and each verdict was written in full to `decision_log` and the
  JSONL log: on fmd 1.5M rows for 153k paths filled 6.3 GB inside the 30-day
  retention, about 21 GB across the fleet. A keep, review or veto that repeats
  the last record for the same artifact version (stable decision id: path,
  device, inode, size) and policy mode is now skipped for 24 hours. A changed
  verdict, a new artifact version, and every decision that may delete are
  always recorded, so the deletion audit trail is unchanged and `sbh explain`
  still finds the current verdict.
- **The daemon's scan walk no longer stats every file** (bd-gh0x;
  `c858c27`). It stat-ed each file of every directory it listed to size the
  directory, though only entries that classify as candidates use the size.
  Those now read their own files, so candidates are sized as before. On a
  180,000-file test tree a walk issued 6,580 `statx` calls instead of
  186,537 and used about a tenth of the CPU (cold btrfs, 8 threads: 1.0 s
  instead of 10.8 s). With file stats, CPU also grew with walker threads,
  from btrfs's per-root inode lock; without them it stays flat. Trees with
  fewer files per directory gain less. CLI walks are unchanged.
- **`sbh status` shows the daemon's RAM-scratch warning** (bd-paeg). The
  observer that relates tmpfs occupancy to RAM and swap logged its warnings
  only to the activity log; `status` now prints the latest one from the last
  35 minutes (tmpfs, swap and process-swap figures, reasons, and the largest
  idle trees) and adds `ram_scratch` to its JSON. Report only: nothing is
  deleted on its account.
- **The I/O-history sampler reads one `/proc` file per process** (bd-du48;
  `678707e`). Every 30 s the monitor thread listed every process with its
  `comm`, `status` and `stat` files and `exe` and `cwd` links, though the
  sampler uses only the pid and start time, both in `/proc/<pid>/stat`.

### Fixed

- **rch's Go caches are no longer deleted between a project's jobs**
  (bd-q0ms). rch points GOCACHE, GOMODCACHE and GOPATH of every job at
  `<project>/.rch-go/{cache,mod,path}` in the synced project, which later jobs
  reuse. A module cache is written only when a module is downloaded, so it
  looked idle while builds read it. Workers deleted these caches about 30 min
  after their last download, and the next job fetched them again within
  7-15 minutes. Each such regret locked the Go cache category on that host
  for 30 days. Anything under a `.rch-go` dir now gets the rch pool floors
  (168 h, or 60 min at urgency 0.70 and above), measured over the project's
  `.rch-go` tree and `.rch-tmp` (the TMPDIR rch forces on every job). A Go
  build cache named plain `cache` is now recognized as one too. Before, it
  scored as a generic cache and was kept even at Critical.

- **`sbh protect` reports useful marker protection when sacred registration
  fails** (#39). A marker that was created or already exists is retained when
  the active `sacred.toml` is unwritable. Human and JSON results distinguish the
  two steps, and the command uses the existing exit code 4 for partial success
  instead of reporting an undifferentiated I/O failure. JSON also reports
  failures before mutation. Repeated protection requests preserve existing
  marker metadata and symlinks, including `relocatable = false`, and retry
  registration without requiring marker write access.
- **A ballast refill is no longer released seconds after it is written**
  (#38). The provisioning floor was the Orange threshold, but the default
  behavior matrix releases ballast from Orange, so a refill on a Yellow volume
  could end in Orange and the next tick released part of the pool again; each
  cycle wrote and deleted gigabytes for nothing. Every new file must now leave
  the volume outside the least severe level whose behavior releases ballast,
  with `pressure.controller.hysteresis_pct` to spare: 15% free with the
  defaults (`yellow_min_free_pct + hysteresis_pct`), 21% with the v0.5 preset,
  and never lower than the previous floor. The floor only decides whether a
  new file is written; existing ballast files are kept.
- **Forward relocation pins the tree it copies and is allowed to remove.**
  Copying and checksum verification use the opened source directory. Bounded
  descendant fingerprints detect replacements and changes hidden by matching
  counts or coarse timestamps; source, parent, policy and stub evidence are
  renewed before mutation. Renaming aside, publishing a privately built stub,
  and rollback refuse to replace existing occupants, including dangling
  recovery symlinks. Changed sources, moved parents and replaced stubs retain
  the available original, backup and staging data with current recovery paths.
- **Scanner reloads revoke stale target-only cleanup permission** (bd-232u).
  Target-only batches carry the consent under which they were selected. Changes
  to opted-in roots, idle windows, exclusions, or protection invalidate old
  nominations; removing and re-adding a root cannot revive revoked work. The
  executor renews permission at the mutation boundary, after purity inspection,
  so a queued or long-running batch cannot use a withdrawn protection exception.
- **Alternating scan scopes retain event watches and pending coverage**
  (bd-2pi1). Subscriptions follow configured roots instead of each pass's root
  subset. New events invalidate the index once, and work outside the current
  request stays pending without widening that pass. Unmonitored special/catalog
  request paths reconcile explicitly; genuine configuration changes and
  overflows still revoke stale index evidence.
- **Restore cannot reuse foreign staging or overwrite a concurrent occupant.**
  Each relocation restore locks its stub and creates a private random workspace.
  Rsync writes through the opened payload directory, so replaced parent or
  payload pathnames cannot redirect the transfer. Bounded, non-symlink records
  and stub identities are rechecked before publication; publication and rollback
  refuse occupied paths. The previous stub is always retained, even when it
  initially contains only relocation metadata, so late writes through old handles
  survive. Human and JSON output expose its recovery path, and failed attempts
  retain partial or verified data with explicit recovery locations.
- **RAM-backed `check --need` honors the caller's memory limits** (bd-paeg).
  Positive explicit byte requests on Linux tmpfs/ramfs now compare fresh host
  `MemAvailable` with every finite visible cgroup-v2 `memory.high` and
  `memory.max` boundary, using each ancestor's own usage. The tightest observed
  headroom limits the request. No reserve percentage or swap allowance is added;
  throttling and hard limits remain distinct. Known shortfalls exit 1 and
  incomplete evidence exits 4, with a separate `ram_write_admission` JSON report.
  Omitted/zero requests and disk-backed paths avoid this additional query.
- **Compression admission cannot block the monitoring loop** (bd-rxq5).
  Filesystem and device probes now run on a single bounded background worker.
  Ready roots can start while a later probe is blocked; evidence expires after
  60 seconds, and unknown roots cannot delay cleanup. A stuck native call keeps
  its worker slot without preventing monitoring or spawning replacement threads.
  Reloading compression settings, protected paths, or control-file locations
  cancels old work and admission evidence; old discovery progress cannot leak
  into the new scope. Unrelated UI and notification changes retain active work.
- **Relocation honors opt-outs and excluded caches throughout a selected tree.**
  A nested `relocatable = false` marker or excluded component now vetoes its
  enclosing units while leaving safe siblings eligible. Ancestor opt-outs,
  overlapping roots, and protection below `unit_depth` are checked explicitly;
  malformed or unsafe markers cannot grant permission. Apply renews protection
  before copy, after rename, and at source removal, using fresh file and process
  evidence at the final boundary. Late refusals preserve the original data and
  report the verified copy and restore-stub locations for recovery.
- **Relocation reports preserve concurrent transfers and recovery history.**
  Reports and apply runs now share one writer lock across the full ledger
  load/observe/save cycle. Busy or unwritable reports remain useful and expose
  explicit observation-save status; corrupt or unreadable history is preserved
  and blocks applying. Ledger saves use private, exclusively created staging
  files and synchronize both the file and containing directory. Completion
  persistence must succeed before source removal: a failure retains the original
  tree, verified backup, and restore stub and reports their recovery locations.
- **Configured compression roots work on volumes outside deletion scanning**
  (bd-rxq5). Such roots previously had no controller pressure level and never
  started a daemon pass. The tier now samples their own free space using the
  configured percentages and absolute floors, while monitored mounts retain
  their controller levels. These samples do not expand deletion scope, steer
  global pressure, or create cleanup holds through unmonitored aliases.
  Read-only, unreadable, and unknown-capacity volumes remain ineligible.
- **A full memory-pressure queue retains the newest observation.** A busy
  monitor previously lost callbacks once its bounded queue filled, and a steady
  final pressure level produced no replacement event. Overflow now evicts the
  oldest queued observation while preserving normal FIFO delivery. Concurrent
  callbacks are serialized; publishing never waits for queue capacity, even
  after the monitor stops.
- **Compression discovery preserves progress when its byte budget fills**
  (bd-rxq5). A file that fits a fresh pass but not the remaining allowance
  stops discovery with a continuation before that file. Later candidates remain
  reachable even if execution refuses every earlier selection. Files exceeding
  the whole allowance are explicitly skipped; known NOCOMP/inode-flag, shared
  extent and fully encoded exclusions no longer consume the selection budget.
  The executor still requires its complete, fresh admission checks.
- **`sbh tune` says when the activity database is missing, whatever else it
  lists.** The note appeared only when there was nothing else to report, so on
  a host with percentage-based writeback, where tune also lists
  kernel-writeback advice, history-based recommendations were missing without
  explanation. JSON already reported `has_database`.
- **Memory-pressure subscriptions deliver their initial observation.**
  Linux event-backed and polling subscriptions, and the macOS polling fallback,
  now correct the daemon's earlier startup sample even when pressure then stays
  steady. The macOS fallback also reports failed reads as Unknown, clears stale
  counters, and resumes observation after an unreadable first sample. Cancelled
  subscriptions discard late samples; unchanged levels remain deduplicated.
- **Compression requires fresh memory-map evidence before rewriting files**
  (bd-rxq5). Successful scanner snapshots can no longer authorize compression
  for up to 30 seconds after collection. Mutation checks start a new bounded
  process sweep; concurrent sweep contention and incomplete coverage retain
  the file. Failed observations keep a conservative retry backoff, while
  ordinary scanner queries continue to share their existing cache.
- **Target-only protection exceptions are renewed before every deletion**
  (bd-232u). A target that gains a trace directory or session log while earlier
  batch entries are being removed is retained even when its inode is unchanged.
  The final check requires containment, recorded identity, and a complete,
  bounded purity listing. Live policy and compression gates run after this
  filesystem probe so changes during the probe remain effective.
- **Evidence deduplication waits for a successful SQLite write** (bd-jl92).
  Failed inserts remain retryable, KEEP → DELETE → KEEP records the return
  to KEEP, and fallback/suspension/comparator changes remain visible. JSONL
  logging and SQLite recovery continue while the database is unavailable;
  suppressed duplicate traffic still services the JSONL durability timer.
- **Queued deletions recheck live policy and dry-run before each mutation.**
  Observe, FallbackSafe, dry-run, and Enforce-to-Canary transitions defer
  candidates for fresh evaluation. These deferrals do not apply per-path
  failure backoff.

- **Daemon quarantine sweeps now respect Observe, FallbackSafe, and dry-run.**
  These modes retain quarantined payloads while continuing to report held
  inventory. Previously, TTL/cap sweeps and pressure-driven purges could
  permanently remove data even while ordinary candidate deletion was disabled.
- **macOS desktop notifications from the daemon reach the person at the
  screen** (bd-z1nm). The daemon runs as a root LaunchDaemon, where a bare
  `osascript display notification` reaches no one's Notification Center, so
  the desktop channel was silent on every Mac (on 2026-10-22 a memory and disk
  emergency was logged 40 minutes before a kernel panic, and nobody saw it).
  As root it now runs in the console user's GUI session as that user
  (`launchctl asuser`, `sudo -u`), and with nobody at the console it does
  nothing. The channel is still off by default.
- **The ballast headroom floor honors the absolute pressure floors**
  (bd-lxga). It was one percentage for every volume, the Orange threshold but
  at least two points above Red, so `pressure.*_min_free_bytes` lowered a large
  volume's pressure level but not its provisioning floor. A 1.86 TB Mac that
  the byte floors held at Yellow refused every ballast file below about 100 GB
  free and kept an empty reserve. The floor is now worked out per volume from
  the thresholds in force on it. The daemon (at start and on reload),
  `sbh ballast`, the dashboard and the `ballast.reserve` doctor check use it.
  Without byte floors nothing changes.
- **A special-location alert no longer releases ballast, and repeats are one
  alert** (bd-uttn). Each alert released ballast at once, on the location's
  mount or else on the fullest pool, which bypassed the mount's own pressure
  level. On macOS `/tmp` is a special location on the Data volume, and its
  "filling fast" rule fired on ordinary write bursts (about 100 alerts a
  day), so the reserve was spent and never rebuilt. A RAM-backed location
  such as `/dev/shm` gained nothing from freeing disk at all. The alert still
  queues a scan. It now notifies when an episode starts or escalates, with
  the real previous level, and an episode ends only after a whole alert
  interval without an alert.
- **A directory named `target` under a temp root is no longer a cargo target
  on its name alone** (bd-u9ua; `14f5b71`). Without a `Cargo.toml` beside it,
  it now needs cargo's own markers (`CACHEDIR.TAG`, `.rustc_info.json`,
  `debug/`, ...). hfdt stores keep a `target/` of their own: on ts2 the
  daemon deleted it from two agent store copies (2026-09-29), and a 5 GB
  `target/doctor-undo` scored as a 0.93 cargo target.
- **`sbh clean`, `sbh emergency`, and the daemon's pre-scan and index replay
  classify a directory as the walk does** (bd-10yj; `93c6c4f`). They classified by name
  and ignored the walker's verdict, so `clean` missed a Go build cache that
  `scan` nominated, and a tree the walk only descends into (an hfdt store's
  own `target/`, a repo copy's scripts/build directory) could still be nominated by
  its name. On ts2 the daemon made 472 such name-only `target` decisions
  between 10-13 and 10-18.
- **A scan pass that stops on its budget no longer hides unexplored ground
  from the next one** (bd-y70k; `efc01b1`, `ad7fcaf`). After such a pass
  (on ts2, every pass: they stop at 500,000 entries) the daemon cached as
  barren for 30 minutes every listed directory that was not the direct
  parent of a candidate, and the next walk skipped it. That took in a
  candidate's grandparents and the candidate directory itself, and every
  listed directory whose children were still queued, being listed, or
  emitted but never read when the pass stopped. The v2 index still replayed
  candidates it knew; new ones below those directories were not found. The
  walker now reports what a stopped pass left unseen, and nothing at or
  above it is cached. If the walker threads have not stopped 5 seconds
  after the stop, the pass caches nothing.
- **CPU scan budgets apply at Critical, and survive a failed first CPU
  sample** (`41ad7f5`, `de7bb8a`). Sustained Critical pressure bypassed the
  token bucket, and a pass whose first CPU reading failed ran without a CPU
  limit.
- **Zero-byte size hints no longer crowd real candidates out of index
  replay** (`c707669`). Empty estimates are dropped before the replay's
  result limit applies.
- **The compression tier resumes after the files it processed** (`ecd7d1a`).
  A pass that stopped early no longer moved its cursor past the files
  discovery selected but the pass never reached.
- **Target-only reclaim re-checks a target before deleting it** (bd-232u;
  `715913c`). The tier nominates a cargo target dir only while its top level
  holds nothing but cargo's own entries; the executor then checked only that
  it was the same inode. A trace dir or log written into the target while
  its batch waited is now noticed, and the target is kept.
- **`install.sh --dest DIR` leaves the installed service alone** (`2e913dc`).
  It went on to sync the system service from the copy, so an install into a
  scratch directory replaced `/usr/local/bin/sbh` and restarted the daemon
  (two hosts on 2026-10-19, with an e2e fixture's debug build).
- **`install.sh` never downgrades an installed service unasked** (bd-zuuq;
  `2931767`). Its service sync replaced the service's binary whenever it
  differed from the one just installed. A nightly ACFS update, installing
  the latest release (v0.7.9), so put v0.7.9 over a v0.7.10
  `/usr/local/bin/sbh` and restarted the daemon (ts2, 2026-10-20). Without
  `--version`, a service binary that reports a newer release is now left as
  it is, as `sbh update` already did; `--version` still installs an older
  release on purpose.
- **A dropped walk stream stops its walk** (`4a6baa8`). A consumer that went
  away without cancelling, such as a scanner thread that panicked and was
  respawned, left its walker threads listing the rest of the tree with
  nobody reading.
- **The daemon no longer reads its own cgroup's stall as memory pressure**
  (bd-90af). Since 0.7.10 the memory level took the larger of host PSI and
  the PSI of sbh's own cgroup. In a service cgroup that holds only sbh,
  that PSI is the daemon reclaiming its own walk's dentries and page cache
  against `MemoryMax`: on ts2 it rose from 3% to 35% within 10 s while host
  PSI stayed near 2%, and the daemon changed behavior mode 53-146 times an
  hour, narrowing its scan and raising 3-8 Critical+Critical emergency
  notifications an hour. A cgroup that holds only sbh (`cgroup.procs`, no
  descendants in `cgroup.stat`) now defers to host PSI; a shared one, such
  as an agent's scope or a container, still counts.
- **The priority pre-scan no longer starves the walk at Critical**
  (bd-6ydh). Since
  CPU budgets apply at Critical, a pre-scan that probes each nominee's tree
  could spend a pass's whole CPU allowance by itself: on ts2 every pass
  after the sixth stopped inside it after 38-1,041 of /data/tmp's 23,301
  top-level entries, and the walk did not run. The pre-scan now stops at
  half the pass's allowance and the walk gets the rest.

### Removed

- **Five config keys that had no effect** (bd-65vb):
  `scheduler.exploration_quota_fraction`, `scheduler.fp_risk_weight` and
  `scheduler.exploration_weight` (the scheduler's hazard index replaced
  them); `update.background_refresh`, which nothing read; and
  `platform.macos.query_foundation_purgeable`, since the macOS code reads only
  the `SBH_MACOS_QUERY_FOUNDATION_PURGEABLE` environment variable, which stays.
  `update.background_refresh` defaulted to true and was refused together
  with `update.enabled = false`, so turning updates off in `config.toml`
  failed validation unless both lines were set. A file that still sets these
  keys loads; each one is reported as removed (an error only with
  `strict_config = true`). The dashboard's VOI panel no longer shows an
  exploit/explore split computed from the dead quota; each planned path
  still says whether it was an exploration pick. `SBH_UPDATE_BACKGROUND_REFRESH`
  is gone, and `SBH_UPDATE_OPT_OUT` is documented as the environment switch
  it is rather than as a config key.

## v0.7.10

Compare: [`v0.7.9...v0.7.10`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.9...v0.7.10)

Tagged on 2026-10-19 and canaried on a few hosts, but never published as a
GitHub Release. These changes first ship in v0.7.11.

On Btrfs the daemon can now compress cold files instead of deleting
anything (opt-in `[compress]`). It also reclaims idle cargo targets inside
agent scratch that is otherwise protected (`scanner.target_only_roots`).
Most of the fixes come from a Linux host whose `/` sat at Critical for
days:
- the activity database no longer grows by about 0.4 GB a day of
  empty-candidate records;
- the generated unit's memory cap no longer stalls the daemon;
- the RSS limits no longer restart it on a normal working set.

On macOS, the checks for processes using a candidate now report what they
could not see. Running them on a Mac found cases that would have held
every deletion: zombies, unlinked files and guarded descriptors. Those are
fixed. The dashboard leaves the terminal usable after a panic or a kill,
and the release binaries now include it. The native Btrfs and systemd
checks run through dsr before each release; sbh has no GitHub workflows.

### Added

- **Btrfs: the daemon can compress cold files instead of deleting
  anything** (`6bc9fde`). Opt-in with `[compress] enabled = true`, a list
  of `roots` and `allow_zstd_feature = true`. When a root's Btrfs mount
  reaches `start_level` (default yellow), the daemon runs the same
  discover-then-apply pass as `sbh compress --discover --apply`, at most
  one at a time and at most every `interval_minutes` (default 30), bounded
  by `[compress.policy]` (files idle 24 hours and at least 16 MiB, 128
  files and 8 GiB per pass by default). Each file is rewritten losslessly:
  open, mapped, leased, young and shared files are skipped, the file is
  held through a read-only descriptor (running it stays possible), and the
  result is checked against a SHA-256 read back from disk after its cached
  pages are dropped. A started file is finished on its own allowance, not
  the pass deadline, and one an earlier pass stopped inside is finished
  later rather than skipped as compressed. When part of a file does not
  compress, btrfs marks it no-compress (`m` in lsattr); the rest of that
  file is still compressed in the same pass, and the mark stays so later
  passes skip the file instead of rewriting the incompressible part again.
  The tier does not run in observe or fallback-safe mode, under the kill
  switch or in dry-run, and a pass running when the daemon enters one of
  them stops before its next file or chunk. Outcomes go to the
  activity log; an `[SBH-COMPRESS]` line summarizes each pass. Enabling it
  stands in for the CLI's `--quiescent`: a snapshot or reflink made during
  a pass keeps the old extents, so those bytes are freed only when it
  goes. On one host the same method, run by hand, freed several hundred
  GB in two days while deletion freed megabytes an hour.
- **Idle cargo targets inside protected agent scratch are reclaimed**
  (bd-232u). Operators protect a coding agent's session scratch as a
  whole, since it holds temp clones and evidence, but agents also build
  there with `CARGO_TARGET_DIR`. On one 3.6 TB Mac about 151 GB of such
  targets sat untouched for over a day while the volume reached 99% and
  sbh released nothing. Under each `scanner.target_only_roots` root
  (macOS default `/private/tmp/claude-*`; none elsewhere), while its mount
  is at Yellow or above, the daemon now looks every 10 minutes for
  directories with `CACHEDIR.TAG` or `.rustc_info.json` whose top level
  holds only cargo's own entries, with no `.sbh-protect` or `.git` in,
  inside or above them below the root, nothing created or changed within
  `scanner.target_only_idle_hours` (24), and no process with a file open
  or its working directory in them. Those go to the executor as a
  target-only batch pinned to the directories surveyed: the policy mode,
  the decision ledger, the planner and every executor check still apply,
  the executor drops anything outside the root, and only the
  `protected_paths` patterns that protect the root as a whole are lifted
  (one naming something inside it still applies). Everything else under
  the root stays untouchable. A user-scoped macOS daemon cannot see other
  users' processes and so keeps every candidate; the tier needs the
  system-scope service there.
- **macOS: browsers' leftover app copies are reclaimed** (`0bd2dbb`).
  Chrome, Canary, Edge, Brave and Opera copy their app bundle into
  `/var/folders/<xx>/<hash>/X` at every launch and remove the copy only
  when they exit normally. Killed headless browsers left 1,027 of them on
  one Mac. With the v2 engine, a configured user temp dir root
  (`/var/folders/<xx>/<hash>/T`) now brings the `X` directory beside it,
  where only these copies are candidates. A copy is kept while a running
  instance of its browser may own it: one that started up to 10 minutes
  before the copy was made, or any instance for the browser's newest
  copy. Open files can't tell which copy is live: some browsers hold
  nothing open in theirs, and copies made from one binary all link that
  binary. Freed space is smaller than the sizes listed, because the copies
  share blocks with the installed app and with each other.

### Fixed

- **Generated systemd units cap memory at 4096M, not 768M.** The cgroup
  is charged for the dentry and inode cache the walker fills, not only the
  daemon's RSS. On one large host at Critical the cgroup sat at the 768M
  cap with about 400 MiB of that cache. The daemon spent 73-79% of its
  time stalled on memory, and its monitor tick stretched to minutes, so
  its CPU self-report read 220-1093% of a core against a real 100%.
  Raised to 4G at runtime, the next pass ran with no memory stall at
  about 1.1 GiB, and ticks were regular again; when a `daemon-reload`
  restored the 768M drop-in 14 minutes later, the stall was back within a
  minute and the ticks stretched again. The daemon's own RSS limit
  still bounds its allocations; the rest of the cap only bounds
  reclaimable cache. Existing installs keep their unit until `sudo sbh
  service --systemd reinstall-unit` rewrites it; a drop-in that sets
  `MemoryMax=768M` overrides the new unit and must be changed too.
- **The daemon no longer restarts itself on a large host's normal working
  set.** Its RSS limits default to 512 MiB (warning) and 1 GiB (exit),
  from 256 MiB and 500 MiB. Under the 768M cap the kernel had pushed part
  of the daemon's memory into swap, which kept RSS under 500 MiB. Under
  4096M the same host, whose passes stop at the 500k-entry budget, settled
  at 460-490 MiB and passed 545 MiB at the end of a pass. It exited on the
  hard limit under Critical pressure after 52 hours, and the new process
  climbed back to 490 MiB within two hours. Installs that set the limits in
  `[telemetry]` keep their values.
- **The end of a timed-out pass no longer copies every barren directory.**
  The incremental scan cursor cloned each visited directory that had no
  candidates, about 450k paths per pass on that host, and then kept
  50,000. It now clones at most 50,000. Which directories it keeps is
  unchanged: fresh ones first, then the newest cached ones.
- **The RAM-scratch report names the largest tmpfs trees again.** `sbh
  check --ram-scratch` and the daemon's `SBH-RAM-SCRATCH` warning split
  a 20,000-entry budget (8192 in the daemon) evenly across the occupied
  mounts, largest first. On one host with swap 100% full, `/tmp` held
  45 GiB in 128k entries; the report saw a few percent of it, listed
  trees of about 1 GiB, and missed the three of 16.8, 12.3 and 3.9 GiB
  that filled most of it. Mounts are now probed smallest first, so what a runtime
  mount leaves unused passes to the fullest one, and the budgets are
  2,000,000 entries (hard limit 5,000,000) and 1,000,000 in the daemon;
  the existing deadlines still bound the work. A budget hit by many
  directories is reported once.
- **A deferred behavior-mode change now takes effect when its window
  ends.** A memory transition that came within
  `pressure.behavior_hysteresis_secs` of the previous one in the same
  direction was held back and then lost: the memory subscription reports
  a level only when it changes, and the next disk tick evaluated the old
  level, which cancelled the held transition. The daemon then ran in the
  wrong mode until memory changed level again. On one host none of 12
  deferrals in three days was applied, and the next logged change came up
  to four minutes later. The held level now counts as the latest
  reading, survives a config reload, and is retried every 500 ms while
  the daemon sleeps and on every tick; it applies once the window has
  passed.
- **Btrfs compression no longer leaves large files part-compressed**
  (`3110b29`). On Linux 6.17 one defrag call over a large uncompressed
  extent compresses only its first 256 KiB, so `sbh compress --apply`
  left most fresh files partial. A part-compressed file uses more space
  than before, because btrfs keeps the whole original extent while any
  of it is still in use, and later passes refused to touch it again. Each
  256 KiB is now compressed and written to disk before the next, and
  anything still uncompressed in the original extents is retried until
  none is left. A remainder is reported, never counted as compressed. On
  one host's test files, a pass that left both files partial now
  compresses them fully, 20 to 1.2 MiB each.
- **Compression discovery resumes where any budget stopped it**
  (`4a9ed94`). Only the file limit left a continuation, so a walk stopped
  by its directory, entry or time budget started over from the top next
  time: on a temp root with tens of thousands of entries, the daemon tier
  would have compressed the first part and then found nothing new on every
  later pass. Every stop now continues after the last path it fully
  examined, and a directory past the depth limit is skipped instead of
  ending the walk.
- **Empty candidates no longer fill the decision log** (`7d41487`). The
  planner never deletes a candidate that frees nothing, but the scanner
  still sent every one to it, and each became a decision record on every
  pass. On one host at Critical that was 3,479 empty directories every 20
  minutes, about 250,000 records a day kept for 30 days: the activity
  database grew from 1.1 to 1.5 GB in a day while nothing was deleted.
  They are no longer sent.
- **Linux: a Cargo build without HOME keeps its home config's protection**
  (`f0e17ac`). A build run from a systemd unit or under `env -i` has no
  HOME, so Cargo reads the config in its account's home instead. sbh read
  no home config at all and still treated the build as fully inspected,
  so a `build.target-dir` set there wasn't protected. sbh now reads the
  same home config, finding the account from the process's user ID. When
  it can't find the account, it treats the build as not fully inspected
  and deletions wait.
- **Installed Python packages in uv's cache are no longer nominated one
  directory at a time** (`4bdd857`). With `~/.cache` as a scan root, sbh
  nominated `__pycache__` directories inside packages uv had unpacked,
  300–600 times an hour on one host. Running interpreters had them open,
  so every attempt was refused. sbh now leaves the inside of each uv
  cache entry alone; the uv cache as a whole can still be reclaimed.
- **Space freed on ext4 and btrfs is reported, and marked as an estimate**
  (`7eee639`). These filesystems release a deleted file's blocks only when
  they next commit, so the gain measured right after each deletion was
  close to zero. One host reported "0.0 GB freed" while freeing 4–6 GiB
  an hour. There, summaries, status, the dashboard and notifications now
  use the deleted trees' allocated size and say so: "~4.2 GB freed,
  estimated". On btrfs a snapshot or reflink can keep shared blocks, so
  the figure reads "up to 4.2 GB". The new `freed_basis` field in the
  status JSON and state file, and the new `sbh_bytes_freed_basis` metric,
  say how the figure was obtained, and the measured figure is kept
  alongside. sbh's cleanup decisions don't use these figures.
- **"Largest directories" names the real space users on large disks**
  (`59944ea`). When reclaim can't keep up, sbh lists the biggest
  directories on the disk. On multi-terabyte disks it had time to look at
  only a sliver of each, so it named whatever was quick to measure: a
  5 GiB placeholder on one host, "/Applications" on a Mac whose space was
  in temporary agent work. Directories too large to measure fully are now
  estimated by sampling and shown as "~X GiB est.". On a Mac with 1.7 TiB
  used, the home directory ranked first in every trial; before, it wasn't
  listed at all. Estimates of very large trees tend to run low.
- **The log's RAM copy no longer switches on and off near a limit**
  (`12c910f`). When the disk holding sbh's log fills, sbh also writes the
  log to RAM, but stops when RAM or swap runs short. Starting and
  stopping used the same limit, so on one host the copy started 19 times
  and stopped 14 times a day, and each stop lost the lines it was holding.
  Starting now needs more headroom than keeping it running (15% instead
  of 10% of RAM and swap, 25% instead of 20% of the destination), and
  sbh checks that headroom about once a second instead of on every log
  line.
- **Linux: the log's RAM copy also needs headroom in sbh's own cgroup**
  (`9da9e8d`, `4662995`). The host can have plenty of free RAM while the
  service's cgroup, or one above it, sits near its `memory.high`,
  `memory.max` or swap limit; writing the log to RAM there pushes sbh
  toward the cgroup's reclaim or OOM killer. After the host and mount
  checks pass, the same 10% keep and 15% start margins now apply to every
  visible cgroup-v2 scope, each against its own usage. When that evidence
  can't be read (a legacy hierarchy, a hidden ancestor, a limit changing
  mid-read), sbh refuses the RAM copy and stays on disk.
- **Linux: memory pressure inside sbh's own cgroup counts** (`772d43b`,
  `863784f`). The daemon read only the host's memory stall (PSI), so a
  service cgroup stalling on its own limit looked healthy. It now also
  reads its cgroup's `memory.pressure` and uses the larger of the two
  stall figures, never their sum; host page and swap counts are unchanged.
  The memory subscription survives its event source breaking (it falls
  back to sampling once a second) and a failed sample reports the level
  as unknown instead of repeating the last one.
- **macOS: the live-process checks report what they could not see**
  (`16feafc`, `61a303e`, `4c0119a`, `0aaaeef`, `9c7e282`, `9585207`,
  `0741675`, `3684721`, `a588eaf`). Before a deletion, sbh asks which
  processes use the candidate: running builds' outputs, open files,
  executables and memory mappings. On macOS those queries dropped
  processes they could not read and returned what was left as the whole
  answer. They now say when coverage is incomplete (access errors,
  budgets, a process list that would not fit), and the deletion waits;
  what they did see still protects. One query covers all roots under
  shared limits, a stalled native call no longer blocks its caller, and
  the process list grows its buffer instead of retrying at the same size.
- **macOS: deletion no longer waits forever on processes that cannot use a
  candidate** (`00d8b23`). On a busy Mac the new checks above never
  reported complete coverage, even as root, so nothing would have been
  deleted:
  - About 20 zombie processes, children their parents never reaped, read
    as unreadable instead of exited. The errno libproc leaves behind is
    now read.
  - Agent CLIs still running a version their updater had deleted (10 of
    1,670 processes) had no executable path. An unlinked executable or
    open file lies under no candidate root.
  - Apple daemons' guarded descriptors refuse even root. As root, those no
    longer count as missing coverage. Without root, missing privileges
    still hold deletions, as on Linux.

  Also fixed: the macOS build (`mappings.rs` did not compile), two clippy
  lints, and three tests that never passed on a Mac. Measured on the
  3.6 TB Mac these checks were written for, whose daemon runs as root.
- **The dashboard leaves the terminal usable after a panic or a kill**
  (`ca17048`). `sbh dashboard` now opens the terminal through one guard.
  A SIGTERM, SIGHUP, SIGQUIT or SIGINT from another process used to make
  the terminal library restore the screen and then wait 2 s for the
  dashboard, which went on drawing frames over the shell and was then
  killed. The dashboard now notices the signal within 0.2 s, stops
  drawing, restores the terminal and exits with 128 + the signal. In
  builds where a panic unwinds (debug and test builds; release builds
  abort, and the library covers them), the terminal is restored before
  the panic message is printed. The message now stays readable instead of
  being printed on the alternate screen and wiped.
- **`sbh config validate` reports a config that does not parse as
  INVALID again.** Since v0.7.9 the source-root assessment that runs
  first printed "Source-root configuration: FAIL" for a syntax error and
  stopped there, so the real check never ran and its "Configuration is
  INVALID" message was never printed. A load failure is now left to the
  command: `config validate` and a targeted `doctor` report it themselves.
  A plain `sbh doctor`, which the assessment answers alone, still reports
  it there.
- **Release binaries include the dashboard cockpit.** dsr built the
  release binaries without the `tui` feature that Cargo.toml lists for
  them, so `sbh dashboard --new-dashboard` on v0.7.9 said "TUI feature not
  enabled". dsr's build now passes `--features cli,daemon,sqlite,tui`.

## v0.7.9 **[release]**

Compare: [`v0.7.8...v0.7.9`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.8...v0.7.9)

The first published release since v0.7.6: v0.7.7 and v0.7.8 were tagged
but not published, and this release carries everything listed under both.
From those: on a host under memory pressure, a build stuck in `mmap` froze
the daemon's monitor for 19 minutes, and neither the monitor nor scans and
deletions now wait on another process's memory. On Linux, a live build's
command-line output directories, its Cargo config's target and build
directories, and its default `target/` count as in use (also for `sbh
clean` and `sbh emergency`), and a build that can't be fully inspected
holds the batch. Directories with more than 65,536 entries are covered over
successive passes, the root daemon no longer reads kernel pseudo-files
named as Cargo configuration, memory pressure no longer flaps between
levels, scans use 16–21% less CPU, protection refusals are reported as
refusals, and maintenance passes no longer flood the journal.

New in this release, a safety and availability fix set: sbh deleted source
directories named `build` or `dist` inside repo copies under temp roots,
and the shipped code of packages in install caches, on the name alone; such
a directory now counts as output only beside the manifest of a tool that
writes it. One process with tens of thousands of open files (a `bfs`
search) stopped every deletion on its host; the limit is higher and the
log names the process. Under the
hardened systemd unit `sbh install` generates, ballast was never released
for `/`; it now is, and ballast the service can't release is named
instead of counted. Also: `sbh compress --discover --apply` compresses a
directory's cold files in one pass.

### Added

- **`sbh compress --discover --apply` compresses a directory's cold files
  in one pass** (`74e1f93`). Discovery could only list candidates, so
  compressing a tree meant pasting its output into an explicit-file apply.
  With `--apply` and both consents, the same pass now runs every apply check
  on exactly the selected files, and refuses a file that changed since
  discovery or whose root was replaced. Automatic compression under pressure
  is still not enabled.

### Fixed

- **Source directories named `build` or `dist` inside repo copies under a
  temp root are no longer deleted** (`41bce34`). Any `build` or `dist`
  directory under `/tmp` or `/data/tmp` counted as build output on its
  location alone. On one host sbh chose 1,743 of them and deleted 863 from
  agents' verify checkouts and exports, for about 12 KiB each: 711 tracked
  scripts/build source directories and 152 golden-test fixture directories
  (a Rust src/cmd/build module was spared only by the executor's source
  check). Inside a project tree such a directory now needs a project
  manifest beside it to count as output.
- **Packages' shipped code and partial repo copies are kept too**
  (`183fd53`). A `dist/` beside `package.json` counted as output anywhere,
  so sbh deleted the code of three packages in a bun install cache, and a
  partial export with no manifest at all still lost its build directories.
  A `build/` or `dist/` now counts as output only beside the manifest of a
  tool that writes it (JS and Python packaging for `dist/`; CMake, Make,
  Meson, Gradle, Python and JS builds for `build/`), and never inside
  `node_modules` or a package cache. The executor's last-line source check
  now also recognises `.mjs`, `.cjs`, `.mts` and `.cts` files.
- **One process with many open files no longer stops every deletion**
  (`48c1414`, `726c9a2`). sbh reads each process's open files before
  deleting, up to 16,384 per process; past that it couldn't vouch for any
  candidate and held them all, logging only that inspection was
  "incomplete". On one host a long-running `bfs` search with 65,536
  directories open stopped all deletions for hours. The per-process limit
  is now 131,072, and when a limit is hit the log, the scanner's
  "incomplete" line and `sbh explain` name the process.
- **Ballast is released for `/` under a sandboxed systemd unit**
  (`151b50f`). With `ProtectSystem=strict` (what `sbh install` generates for
  a system service), `/` is a read-only mount inside the service and the
  ballast directory a writable bind mount of the same disk. sbh keyed the
  pool to the bind mount and found no pool when `/` itself came under
  pressure: one host logged "released 0 ballast file(s)" at Critical eight
  times in three days. Every mount entry of a pooled disk now reaches its
  pool.
- **The daemon says when it can't release a ballast reserve** (`f1284a9`).
  sbh ballast left in a former pool directory that is read-only to the
  service (outside `ReadWritePaths=`) was skipped silently, and a root `sbh
  ballast status`, run outside the sandbox, counted it as releasable. On
  one host that was the entire root reserve, 10 GiB. The daemon now names
  such directories at startup, with the remedy, and `sbh --json ballast
  status` lists them under `unreachable_reserve`.
- **A root `sbh ballast status` no longer counts that reserve as
  releasable** (`54bfabb`). Outside the service's sandbox `/` is writable,
  so the CLI still adopted the read-only reserve and reported it as
  releasable (10.7 GB on that host, which the daemon could never release).
  The CLI now reads the installed unit and its drop-ins, and a reserve
  directory that no `ReadWritePaths=` entry grants under
  `ProtectSystem=strict` is listed as unreachable instead. Human output
  names it per volume, with the remedy.

## v0.7.8

Compare: [`v0.7.7...v0.7.8`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.7...v0.7.8)

Tagged (`5bc148d`) but not published: v0.7.9 followed the same day with
fixes found during its canary. Its changes ship in v0.7.9.

v0.7.7 was tagged but held back, because its build-inspection rework left
Linux `sbh clean` and `sbh emergency` without a live build's declared
directories. This version fixed that and carried everything listed under
v0.7.7. On a host under memory
pressure, a build stuck in `mmap` froze the daemon's monitor for 19
minutes: no pressure response and no ballast release on a Critical host.
Neither the monitor nor scans and deletions now wait on another process's
memory. On Linux, a live build's command-line output directories, its
Cargo config's target and build directories, and its default `target/`
count as in use, and a build that can't be fully inspected holds the
batch. Also: directories with more than 65,536 entries are covered over
successive passes, a local user can no longer make the root daemon read
kernel pseudo-files as Cargo configuration, memory pressure no longer flaps
between levels, scan workers hand over results in batches (16–21% less
user CPU), protection refusals are reported as refusals, and maintenance
passes no longer flood the journal with repeated "keep" lines.

### Fixed

- **Linux `sbh clean` and `sbh emergency` keep a live build's declared
  directories** (`5b7faf8`). v0.7.7's build-inspection rework (`e089850`)
  moved declared build directories (`CARGO_TARGET_DIR`, `--target-dir`,
  Cargo config) into the checked collector the daemon uses, but left the
  collector behind interactive `clean` and `emergency` with open-file
  evidence only. A running build's target directory with nothing open
  beneath it, such as the local side of an `rch` build, lost its veto and
  could be deleted by a manual clean. That collector now uses the same
  checked composition, and its coverage is complete only when both the
  open-file and build observations are. v0.7.6 was not affected.
- **`cargo d` holds its default target like `cargo doc`** (`d5dafbf`). On
  Linux a running cargo's default `target/` counts as in use before its
  first artifact exists, but only for known build subcommands; Cargo's
  built-in alias `d` was missing (`b`, `c`, `t` and `r` were covered).

### Changed

- **Maintenance passes stop repeating the same "keep" lines** (`94a2e3d`).
  A maintenance pass logs why each classified entry was kept, and the same
  entries recur on every pass: on one host that was 100,000 identical lines
  a day, 95% of sbh's journal, on a disk at 95%. Each path is now logged
  when first seen, when its verdict changes, and otherwise hourly.

## v0.7.7

Compare: [`v0.7.6...v0.7.7`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.6...v0.7.7)

Tagged (`adc802a`) but not published: it carried the Linux `sbh clean` /
`sbh emergency` regression fixed in v0.7.8. Its other changes ship in
v0.7.8.

An availability and safety release. On a host under memory pressure, a
build stuck in `mmap` froze the daemon's monitor for 19 minutes: no pressure
response and no ballast release on a Critical host. Neither the monitor nor
scans and deletions now wait on another process's memory. On Linux, a live
build's command-line output directories, its Cargo config's target and
build directories, and its default `target/` now count as in use, and a
build that can't be fully inspected holds the batch. Also: directories with
more than 65,536 entries are covered over successive passes, a local user
can no longer make the root daemon read kernel pseudo-files as Cargo
configuration, memory pressure no longer flaps between levels, scan workers
hand over results in batches (16–21% less user CPU), and protection
refusals are reported as refusals.

### Fixed

- **A directory with more than 65,536 entries is covered over successive
  passes** (`d1f154d`). The walker stopped at that many entries and
  started at the top again every pass, so the rest was never visited. On
  btrfs, which lists entries in creation order, that is the newest ones:
  a 68,519-entry `/data/tmp` hid its newest 2,984 entries (40 GiB) from
  every pass. Each pass now processes the next 65,536 entries, and every
  name is still read, so a `.sbh-protect` marker anywhere in a large
  directory protects it.
- **On Linux, build output directories named on a live build's command
  line count as in use** (`0c64ff6`, `a7838ef`). sbh read a build
  process's environment but not its arguments, so it could delete a
  running build's `cargo --target-dir` directory (also via `cargo-clippy`
  and rch's `cargo-rch-real`), or rustc's `-C incremental=` cache outside
  the target directory. It now also tracks `CARGO_BUILD_TARGET_DIR`,
  `CARGO_BUILD_BUILD_DIR` and an inherited `OUT_DIR` separately from the
  final artifacts. If a known build tool's process details can't be read
  in full, the deletion waits; a build process caught while exiting gets
  a few milliseconds to finish first (`8a89b93`), or busy build hosts
  held most batches.
- **On Linux, a running cargo's configured and default target directories
  count as in use** (`e688393`, `5441d1a`, `8177792`). A `build.target-dir`
  or `build-dir` set in a Cargo config file (the hierarchy above the build,
  the cargo home's config, `--config` files and inline values, and their
  includes) was not seen at all. Nor was a build's default `target/`
  before its first artifact existed. sbh now reads those config files, bounded and without running
  Cargo, and derives the default target from the package or workspace
  manifest (`--manifest-path`, virtual and nested workspaces). A config
  file that disappears or changes while sbh reads it counts as unreadable,
  not absent, so the deletion waits.
- **Build inspection that can't finish holds the batch** (`e089850`,
  `900c47a`). The executor re-checks live builds' declared directories for
  each batch but ignored whether that check finished. Within 20 seconds of
  a complete open-file sweep, a build whose workspace manifest couldn't be
  read could lose its target's protection. An incomplete check now holds
  the batch, as an incomplete open-file sweep already did, in scoring, the
  executor and compression.
- **The root daemon no longer reads kernel pseudo-files a user names as
  Cargo configuration** (`c9c971e`). Any local user could start a process
  named `cargo` with `--config /proc/kmsg`, and every sweep then read it
  as root, draining the kernel log; a directory swapped for a symlink
  mid-check could even make root open a device. On Linux, configuration
  paths are now opened without following any symlink, and files on procfs,
  sysfs, debugfs, tracefs and similar filesystems are refused unread.
- **A wedged process can no longer freeze the daemon's monitor**
  (`c1d8f23`). Reading another process's command line waits for that
  process's memory-map lock. Under memory pressure a build stuck in `mmap`
  held it for 19 minutes, and the daemon's monitor thread, which read every
  process's command line for its I/O history and regret checks, waited
  with it: no logging, no pressure response, no ballast release on a
  Critical host. Those checks never used the command line and no longer
  read it.
- **A wedged process can no longer stall scans or deletions either**
  (`3b45c3d`, `bbf3867`). Two more readers waited on that lock. The
  scanner's index of what live processes use read every process's command
  line, for names and working directories it gets elsewhere; it no longer
  does. The build inspection before each deletion batch must read build
  tools' environments and arguments, so on Linux each read now runs on a
  helper thread and is abandoned at the inspection's 30-second deadline.
  A process whose read is stuck counts as not inspected, so the batch
  waits as for any incomplete check. It costs one blocked thread until it
  recovers, not one per sweep.
- **An unexpandable `CARGO_BUILD_BUILD_DIR` holds the batch** (`3b45c3d`).
  A build-dir template (`{workspace-root}`, `{cargo-cache-home}`, ...) in
  a build's environment was skipped silently, though the same template in
  a Cargo config file already held the batch. Both now do; the build's
  other declared directories stay protected either way.
- **Protection refusals are reported as refusals** (bd-drua; `30f55e1`).
  A candidate the daemon's executor refused because it is protected (an
  `.sbh-protect` marker, a sacred path, or a protection check that failed
  and is treated as protected) was counted under `target_free_reached`,
  documented as "not a refusal — a success". It is now `sacred_stowaway`.
  A batch cut short by shutdown reports the new `shutting_down` reason and
  no longer puts the rest of the batch on per-path backoff.
- **Naming what fills an unreclaimable mount stays bounded and can't stall
  the monitor** (`5b4bc8e`, `4e8036b`). When a mount under pressure has
  nothing sbh can delete, the daemon reports its largest directories. That
  probe restarted its budget for each directory and ran on the monitor
  thread. One entry and time budget now covers the whole mount, the
  monitor waits a bounded time and never on a stalled probe, symlinks are
  not followed, and a cut-short inventory reports its sizes as lower
  bounds.

### Changed

- **Scan workers hand their results over in batches** (bd-vf9z;
  `7eac2c7`). Each walker thread sent one message per directory, so the
  collector waited on the channel, spinning and then yielding, once per
  directory; on a loaded Mac the daemon's scanner thread spent about a
  third of its time in those yields. Workers now send up to 64 entries at
  a time, and whatever they hold before they wait for more work. Scanning
  a 200,000-directory tree took 82–95% fewer voluntary context switches
  and 16–21% less user CPU, in the same wall time.
- **Memory pressure no longer flaps between levels** (`14530fe`). On
  Linux, memory pressure is the kernel's 10-second stall average against
  fixed thresholds (Warn 5%, Critical 20%). With the average hovering near
  5%, the daemon switched between Normal and Warn every few seconds (up to
  31 behavior changes an hour on one host), changing how aggressively it
  scans each time. A level is now left only once the average falls a
  fifth below its threshold. And a host that goes quiet after pressure is
  now seen to recover: the daemon checked again only when a new stall
  occurred, so it could stay at Warn or Critical indefinitely.
- **The RSS warning no longer repeats every minute** (`13e8d5c`). While RSS
  stayed over the warning level (256 MiB), the daemon logged the same
  warning on every state write, about 1,440 lines a day on a host whose
  tree needs ~300 MiB. It is now logged when RSS crosses the level, then
  hourly or after another 64 MiB of growth.

## v0.7.6 **[release]**

Compare: [`v0.7.5...v0.7.6`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.5...v0.7.6)

A safety release. sbh v0.7.5 could delete the target directory of a build
offloaded with `rch exec`, because it didn't count `rch` as a build process,
and under Critical pressure it could choose to delete an empty directory,
which frees nothing. A user-scoped macOS sbh could delete a small candidate
that another user's process held open. Generated systemd units now give the
daemon room above its own memory limit and cap glibc's malloc arenas. Also:
`sbh check` honours the absolute free-space floors, the root `install.sh`
honours `--dest`, a `kill -USR1` scan is no longer dropped, the activity
log's RAM fallback keeps clear of a full RAM filesystem, and sbh's HTTP
User-Agent names sbh.

### Fixed

- **An offloaded `rch` build's target directory counts as in use**
  (`eb43d58`). `rch exec -- cargo build` compiles on a worker, so the only
  local process is `rch`, which sbh did not treat as a build process, and
  nothing holds the `CARGO_TARGET_DIR` open until the artifacts sync back.
  On a dispatcher, v0.7.5 deleted a live build's fresh, empty target
  directory eight minutes into the build, and the sync-back recreated it.
  `rch` now counts as a Rust build process, so the `CARGO_TARGET_DIR` and
  cargo home named in its environment are in use while it runs.
- **The planner never deletes an empty candidate** (`eb43d58`). At
  Critical pressure with no risk budget, it could choose a 0-byte candidate,
  which frees nothing and still risks a live directory. That empty target
  above was such a choice.
- **A `kill -USR1` scan is no longer dropped while the scanner is busy**
  (`911c776`). With the scan queue full, the forced scan was discarded
  after 100 ms while the log said "forced scan triggered". It is now
  retried every monitor tick until queued, and the log says when it was
  deferred and when it was queued.
- **`sbh check` honours the absolute free-space floors** (`bca8ba4`). It
  compared free space with the Yellow percentage alone and ignored the
  `*_min_free_bytes` floors that the daemon's levels use, so a large disk
  with hundreds of gigabytes free could still fail the check: `sbh check
  --need 20G` exited 1 on a 3.6 TiB volume with 453 GB free. `check` now
  uses the daemon's Yellow line for that volume; `--target-free` still
  overrides it.
- **The root `install.sh` honours `--dest` and refuses unknown arguments**
  (bd-fgxo; `651445a`). It never parsed its arguments, so `--dest /opt/x`
  installed to `$SBH_INSTALL_DIR` or `/usr/local/bin` and, run as root,
  silently replaced the system daemon's binary. It now takes `--dest`,
  `--version` and `--help`; anything else exits 2 before downloading.
- **A user-scoped macOS sbh no longer deletes what it cannot check**
  (bd-1ouz; `645e0d2`). Run without root, macOS hides other users' open
  files. The v1 scanner refused every candidate for that reason, but the v2
  scanner, its index replay, and the CLI's `clean`, `emergency` and `scan`
  checked open files only for large candidates outside cache categories, so
  a small candidate could be deleted while another user's process held it.
  Every path now refuses such candidates, and `clean`/`emergency` print a
  hint to run `sudo sbh <command>` or the system-scope daemon. Root sbh and
  every Linux sbh are unchanged.
- **The activity log's fallback and mirror stay off a RAM filesystem that
  is short of room** (`c0fa218`, `01b8cc1`, `1165983`). A fallback or
  mirror log on tmpfs is used only while the host has at least 10% of its
  RAM available, its filesystem 20% free and, if it has swap, 10% of the
  swap free; counters that can't be read or don't add up count as a
  refusal. The check runs on open, recovery, writes, flushes, idle ticks
  and shutdown. A refused mirror stops while the primary log carries on; a
  refused fallback sends later records to stderr and drops its pending
  buffer instead of flushing it into RAM. sbh prints `[SBH-JSONL]
  fallback/mirror refused` at most every 30 seconds. The 16 MiB cap on the
  fallback and mirror now holds for a single oversized record and after a
  failed rotation, and a handover no longer opens the same file with two
  writers. Details in `docs/ram-scratch.md`.

### Changed

- **Generated systemd units cap memory at 768M, above the daemon's own
  limit** (`cb6e62c`). `MemoryMax=256M` sat below the daemon's 500 MiB RSS
  hard limit, so on a tree that needed more than 256 MiB the kernel
  killed the daemon, possibly mid-deletion, before it could exit cleanly
  and be restarted. A host scanning 500k entries per pass needs about
  290 MiB. Existing installs keep their unit until `sudo sbh service
  --systemd reinstall-unit` rewrites it (or a drop-in sets the two
  `[Service]` lines `MemoryMax=768M` and `Environment=MALLOC_ARENA_MAX=2`).
- **Generated systemd units cap glibc malloc arenas at two** (`8da899d`).
  glibc keeps a malloc arena per scanner thread along with its freed pages,
  so on a large tree the daemon's RSS settled at about twice its live set:
  on a host scanning 500k entries per pass it reached 480–499 MiB and once
  exited on the 500 MiB hard limit. With `MALLOC_ARENA_MAX=2` it held at
  about 290 MiB for an hour at the same scan CPU. Units written by other
  installers can add the line in a drop-in.
- **sbh identifies itself honestly in HTTP requests** (`2eb0210`). The
  updater, release-asset downloads and webhook notifications sent a
  User-Agent borrowed from other companies' clients. They now send
  `sbh (+https://github.com/Dicklesworthstone/storage_ballast_helper)`.

## v0.7.5 **[release]**

Compare: [`v0.7.4...v0.7.5`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.4...v0.7.5)

A safety release. sbh v0.7.4 and earlier could delete a Python virtual
environment that a long-running job was still using, because uv marks every
venv with a cache tag, and could delete a freshly copied or moved temp tree
two minutes after it arrived when the disk was under pressure. This release
also adds `sbh relocate`, and `sbh compress` no longer rewrites files inside
Git repositories.

### Fixed

- **A Python venv is not a cache because uv tagged it** (bd-tx4l). uv writes
  a `CACHEDIR.TAG` into every venv it creates so that backup tools skip it.
  sbh read the tag as "regenerable cache", so an idle venv whose name matched
  no pattern was reclaimable at any pressure, including Green. On one host
  sbh quarantined three venvs of a running job between uses, and the job's
  next step failed with `ModuleNotFoundError`. A tag beside a `pyvenv.cfg`
  is no longer cache evidence (`24be113`).
- **A tree that has just arrived keeps its real age under pressure**
  (bd-macg; JE's policy decision). At Orange or above, a classified artifact
  in a temp root seen for two minutes was treated as old enough to delete.
  That shortened the wait for trees that had just been copied, moved or
  extracted, not only for old trees with fresh contents: a fresh copy of
  relocated scratch was deleted five minutes after it was made. A
  candidate whose root was born or moved into place less than the minimum
  age ago now keeps its real age; an old build tree with fresh writes inside
  is still fast-tracked (`1426666`). This does not make a temp root a safe
  place to keep a copy: once older than the minimum age, it is reclaimable.
  Protect such a copy with `sbh protect`, or keep it outside the scan roots.
- `sbh compress` skips files inside Git work trees and repository internals
  (bd-1p9j; `9d9a1bf`, `b9cafb1`).
- `sbh explain --why-not <dir>` walks only the directory it explains. It
  walked every sibling as well, so in a crowded `$TMPDIR` on macOS it did not
  finish in three minutes (bd-g3g3; `898d309`).
- **The socket evidence fails closed** (`9916f43`, `a828c3c`). A
  `/proc/net/unix` table that cannot be read, is too large, or is malformed
  or truncated no longer counts as "no socket here": the sweep is incomplete
  and the batch is held, as for any other unreadable process evidence. A
  socket bound to a relative path names no file and holds nothing; Postfix
  binds its sockets that way, and holding on them would have stopped all
  reclaim on any host running it.
- **A stop requested while the first start is still writing ballast is not
  held off** (`7d96b0b`). The start-timeout extension added in v0.7.4 also
  extended systemd's stop timeout, and provisioning ignored the request
  until every pool was full; `systemctl stop` waited minutes. Provisioning
  now stops before its next file, and the extension ends with the stop
  request.
- `sbh install --ballast-count` and `--ballast-size` reach the config it
  writes, so the daemon keeps the ballast the install was told to provision
  instead of the default 10 x 1 GiB per pool (bd-ncxh; `c77b89f`).
- **Writeback tuning is never applied from inside a container** (bd-pivw;
  `59bda6e`). `vm.dirty_*` is shared with the host, so `sbh install` or
  `sbh tune --apply` in a privileged container set the host's limits, sized
  for the container's view. Under Docker, Podman, systemd-nspawn or LXC sbh
  now writes no sysctl snippet, applies nothing, and says to tune on the
  host.
- **The log is not mirrored into RAM that is already short** (bd-ffjj;
  `0ab5535`, `b36e956`). When the log's own disk is pressured the daemon
  copies its log lines to `/dev/shm`; it did so even with `/dev/shm` nearly
  full and swap exhausted. It now copies only while `/dev/shm` has a fifth
  of its space free and swap is not nearly full, re-checks every 30 seconds,
  and logs why when it stops or skips the copy.
- **Locks are released when sbh lets go of them, even while it is starting
  another process** (`b9e925f`, `ddc6a16`). A lock stayed held for as long
  as a child process being started still had a copy of its descriptor.
  So the daemon's next ballast replenish could find the pool "busy" right
  after a release. And `sbh compress --recover-journal`, run just after a
  pass, could report that pass as still running. Both locks are now
  released explicitly, and recovery also waits up to two seconds for a lock
  before calling a pass live.
- `install.sh` reads the latest release tag from GitHub API responses
  served as one-line JSON, where it took part of the release notes as the
  version (`8023aa9`).

### Added

- **`sbh relocate`** (`0991337`, `91f0464`): moves a protected scratch tree that
  has been dormant for weeks to another disk or host and leaves a stub in its
  place. **It does nothing after install:** it moves nothing unless
  `/etc/sbh/relocation.toml` sets `enabled = true` and a `target`, and turning
  it on is a per-host decision. Without that, `sbh relocate` only reports.
  - Linux only for moves; macOS can report.
  - Only `/tmp`, `/var/tmp`, `/dev/shm` and `/data/tmp` are considered, never
    home or project trees. Cargo, rch, cass and agent-mail paths are never
    moved, and a marker can opt a tree out (`relocatable = false`).
  - A tree qualifies only if nothing in it has changed or been read for 14
    days (on a `noatime` mount, 14 days of observation first), no process
    holds it, it is at least 256 MiB, and it crosses no mount.
  - A move copies, verifies the copy by checksum, re-checks the tree, writes
    the stub, and only then removes the original, without crossing into any
    other mount. `sbh relocate --restore <stub>` brings a tree back; a stub
    something else has written into is kept aside and reported.

### Documentation

- The README explains how to verify a release: the minisign public key
  (key id `1BBD79B28BF718D0`) and the commands that check the signed
  manifest and an archive against it (`ca1b62a`).

## v0.7.4 **[release]**

Compare: [`v0.7.3...v0.7.4`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.3...v0.7.4)

A safety release. sbh v0.7.3 and earlier could delete the directory of a
server that was still serving a Unix-domain socket from it, because socket
descriptors were invisible to the in-use check. This release also lets a
fresh system install start on its first attempt, stops a refused candidate
from being planned again on every pass, and adds a read-only check of tmpfs
scratch against RAM and swap and an opt-in Btrfs compression command.

### Fixed

- **A process serving a Unix socket now holds the socket's directory**
  (bd-zx8b). The in-use check read only descriptors that carry a file path.
  On macOS a socket descriptor is not a file, and on Linux it shows only as
  `socket:[inode]`, so a directory holding nothing but a served socket looked
  unused at any age: tmux's `/tmp/tmux-<uid>`, an ssh-agent directory, a
  launchd listener. On two Macs sbh deleted the `/private/tmp/com.apple.launchd.*`
  directories of a running iOS Simulator (`launchd_sim`, `testmanagerd`),
  after which XCTest and the Web Inspector could no longer reach it. sbh now
  resolves socket descriptors to the path they are bound to:
  `PROC_PIDFDSOCKETINFO` on macOS, `/proc/net/unix` on Linux. This covers
  scoring and the deletion preflight's last check (`8eff34e`).
- **A fresh system install starts on the first try.**
  - `sbh install --systemd --scope system` creates every directory it lists
    in `ReadWritePaths=` before it enables the unit. A missing one made
    systemd fail the unit with `226/NAMESPACE` (bd-2dzx; `10dd6ce`,
    `c60b38a`).
  - The daemon writes its ballast before it reports ready. On a fresh host
    that can be gigabytes per pool, written as random data on Btrfs, ZFS and
    bcachefs, and it outlasted the unit's 30-second start timeout: 20 GiB took
    45 s. systemd killed the first start. Repeated timeouts can reach
    systemd's start limit and leave the service failed. The daemon now asks
    systemd for more time (`EXTEND_TIMEOUT_USEC`) every 10 s while it
    provisions, for up to 15 minutes (bd-yqg0; `1416b93`).
- **A candidate that is always refused is not planned on every pass**
  (bd-pb40). A uv cache, which the deletion preflight refuses because it
  holds Git checkouts, was planned 72 times in a few hours on one host and
  over a hundred on another, and every pass counted as dispatched but freed
  nothing. The per-path backoff meant to stop this never held. The scanner
  index was keyed on each pass's roots and was rebuilt on about half the
  passes, and the pre-scan and the walk each reset the other's backoff.
  The index is now kept across passes over different roots, and the backoff
  stays with the directory until the directory itself changes (`d71e452`).
- The `[SBH-SAFETY] open-file sweep incomplete` line names a refused build
  tool first, with the number of other refused processes. Before, it named
  the first refusal, usually pid 1 (bd-3maz; `af41970`).

### Added

- **`sbh check --ram-scratch`** (Linux, read-only; bd-ffjj). It compares what
  the tmpfs mounts (`/tmp`, `/dev/shm`, `/run`, `/run/user/<uid>`) hold
  with host RAM and swap. It warns when they hold more than half of RAM, or
  when swap is nearly full and they hold more than all processes have
  swapped out. On a warning it names the largest top-level entries with
  owner and idle hours. On one host idle agent scratch had filled all 64 GiB
  of swap while sbh reported only "/dev/shm 20% free". The daemon samples the
  same check every five minutes and logs a risk at most every 15 minutes. It
  adds no deletion roots (`22ec3b4`, `ddbfa04`, `ad0d3f9`).
- **`sbh compress`** (Linux x86-64 and AArch64 on Btrfs; bd-rxq5): lossless
  zstd compression of cold, unshared files named explicitly. Preview is the
  default. Applying needs `--apply` with both `--allow-zstd-feature` and
  `--quiescent`. Each change is recorded in a journal before and after it
  happens.
  - `--discover` lists cold candidates under directory roots without changing
    anything.
  - `--recover-journal` inspects an interrupted run.
  - `sbh explain --id compress:RUN:SEQ` explains one operation.
  - Outcomes go to the activity log.

  Nothing is compressed automatically. See `docs/btrfs-compression.md`
  (`f021401`, `ed3be77`, `4a80038`, `9a25898`, `e6cbc44`, `47d4be5`,
  `f569683`, `9bf82e2`, `f1c1adb`, `42d74fa`, `e4c3478`).

### Changed

- Linux: one `/proc/<pid>/maps` pass now serves all scan roots, instead of
  one per root (`5bb8269`).

### Known limitations

- Socket evidence covers sockets in sbh's own network namespace and sockets
  bound to absolute paths. A server inside a container with its own network
  namespace, or one that bound a relative path, is not seen.
- `sbh compress --discover` does not check live processes or physical extents.
  Preview and apply of the selected files do.

## v0.7.3 **[release]**

Compare: [`v0.7.2...v0.7.3`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.2...v0.7.3)

A safety release. sbh v0.5.0 through v0.7.2 could delete the `registry/`
and `git/` caches of a cargo home that a running build was using: rch
renames cargo `cargo-rch-real`, and neither that name nor build scripts
counted as a build tool, so a live build's default `~/.cargo` was
unprotected (bd-d1kt). v0.7.3 holds such caches on Linux and macOS, and an
idle daemon no longer spends a large share of a core rescanning a busy temp
root (bd-os02).

### Upgrade note: `sbh update` from v0.7.2

- The update from v0.7.2 is performed by v0.7.2's updater. Where sbh runs
  from outside `/usr/local/bin` and `/usr/bin` (for example `~/.local/bin`),
  that updater installs v0.7.3 and then exits 2 with "could not locate sbh
  binary", leaving the service on the old binary (#35). Restart the service
  once (`systemctl restart sbh`, or `systemctl --user restart sbh` for a
  user install). `install.sh` is not affected, and updates from v0.7.3 on
  restart the service themselves.

### Upgrade note: rollback snapshots

- `sbh update --rollback` now refuses a snapshot without a recorded SHA-256.
  Snapshots taken by v0.7.2 and earlier have none, so they cannot be rolled
  back to; the first update made by this release takes a verifiable one.

### Known limitations

- macOS withholds the environment of Apple platform binaries (Xcode's
  `clang` and `swift`, `/usr/bin/python3`) from every other process, root
  included. For a build run by one of those, sbh sees its working directory
  and open files but not the caches its environment names. Builds run by
  rustup's cargo and rustc or by Homebrew's tools are seen in full (bd-j7ho).
- A daemon that cannot inspect every process (a user-scope install, or a
  daemon without `cap_sys_ptrace`) holds every batch while such a process is
  running instead of guessing. On such hosts it reclaims little (#27).
  The `[SBH-SAFETY] open-file sweep incomplete` line such a daemon logs
  names the first process it was refused, usually pid 1, rather than the
  build that matters (bd-3maz, fixed after this release).
- On a fresh host, `sbh install --systemd --scope system` can list
  `ReadWritePaths=` entries that do not exist yet, and the unit then fails
  with `226/NAMESPACE`. v0.7.2 does the same; create the listed directories
  and restart the unit (bd-2dzx).

### Changed

- **Caches are checked for in-use evidence at any size.** Scoring used to
  probe live processes only for candidates of at least
  `active_reference_min_size_bytes` (100 MiB). A small cache under a running
  build was nominated with no evidence at all; in a real-build test a fresh
  62 MB default `~/.cargo` was approved and only the deletion preflight
  stopped it. Cache candidates (`cachedir-tagged-cache`, cargo stores, catalog
  caches, Go caches) are now always probed. When the probe cannot complete,
  the candidate is vetoed with the reason, never approved. `sbh explain
  --why-not` now always probes, as its documentation said (`e9b5c55`).
- **Empty-pass backoff survives a threshold that flaps.** A rise in pressure
  since the last pass clears the backoff. A host whose free space hovers at
  the Red line crossed it every minute or two and never reached the
  terminal-idle pacing: one host reset its backoff 365 times in 6 hours and
  ran 816 passes, 723 of them finding nothing. A return to a level that came
  back empty within the last five minutes now keeps the backoff; a rise above
  it still resets it (`cdbdb75`).
- Default npm, pip and uv caches count as in use while a package manager
  runs: `~/.npm` for npm and npx, `~/.cache/pip` (macOS:
  `~/Library/Caches/pip`) for pip, and uv's cache under `XDG_CACHE_HOME` or
  `~/.cache/uv`, unless an explicit override names another place. A plain
  node or python process implies none of them (`d5392cf`).

- #33 source-root detection is report-only in this release; enforcement is
  pending a narrower definition. `sbh doctor` lists each scanner root with
  any Git work tree found beneath it, or `unverified` when the bounded
  inspection could not finish, and `sbh doctor <target>` and
  `sbh config validate` print the same findings as warnings. They do not
  change `valid` or the exit code, and nothing is refused: on real hosts every
  temp root holds a checkout or exceeds the inspection budget.

### Fixed

- sbh no longer deletes the cargo home of a running build (bd-d1kt). Under
  Orange or higher pressure, the `registry/` and `git/` of a live cargo home
  were reclaimed minutes after creation: on the rch workers the shared cargo
  cache was deleted under running builds again and again (eleven times on
  one host in a day), and the builds failed with their dependency sources
  gone. Three causes are fixed:
  - under pressure, a cache seen for two minutes was given the minimum age
    at once. No cache of any kind, and no cargo home by name, is shortened
    that way now: it has to be its real age. In a real-build test on macOS a
    default `~/.cargo/registry/src` extracted 174 s earlier was deleted at
    "age 300 s" under the running build;
  - sbh 0.7.2 and earlier did not recognise cargo when rch has renamed it
    `cargo-rch-real` (the usual name on hosts with rch), nor build scripts,
    as build tools. A live build's default-home cache was therefore
    unprotected whenever only those were running, even though the evidence
    was there to read. Both are recognised now, and both run with cargo's
    environment;
  - a process whose working directory is inside a tree now counts as using
    it;
  - on Linux, the cargo home and target directory of a running cargo or
    rustc count as in use for as long as it runs: `CARGO_HOME` and
    `CARGO_TARGET_DIR` from its environment, or `$HOME/.cargo` when it sets
    no `CARGO_HOME`. Builds from the default home were hit almost as often:
    in one 12-hour window of fleet logs, 15 of 35 deletions of
    `~/.cargo/registry` and `~/.cargo/git/db` stores were recreated under a
    live process.
  `sbh explain` names the process and the reason. Affected: v0.5.0 through
  v0.7.2 (`53942a3`, `5a6f04a`, `11a609c`).
- macOS: live builds are now held. A build holds its caches as it does on Linux: sbh reads a
  process's working directory (`PROC_PIDVNODEPATHINFO`) and the environment
  and arguments of recognised build tools (`KERN_PROCARGS2`), including
  `python -m pip` and Node-hosted npm, through bounded read-only calls in
  `sbh_mach` (`538f362`, `22491fa`, `4efa6a6`).
- A cache or output directory a live build names protects everything below
  it, also when the candidate is reached by another spelling (a symlinked or
  bind-mounted parent), in both unlink and quarantine mode (`3b821ff`,
  `c17cb96`).
- Linux: a refused read of a process's working directory, or of a build
  tool's environment, makes the deletion preflight's process sweep
  incomplete, and the batch is held (`open_scan_incomplete`). Before, the
  refusal was ignored and that process counted as using nothing. The journal
  names the pid and the file (`e9b5c55`).
- On Linux, live builds of other toolchains hold their caches the same way
  (bd-j7ho): Go's build and module caches (`GOCACHE`, `GOMODCACHE`,
  `GOTMPDIR`, or their defaults under `XDG_CACHE_HOME`, the first `GOPATH`
  element and `$HOME`), npm's (`npm_config_cache`), uv's and pip's
  (`UV_CACHE_DIR`, `PIP_CACHE_DIR`), and sccache's and ccache's
  (`SCCACHE_DIR`, `CCACHE_DIR`). sbh reads these only from the environment of
  a process with a recognised build-tool name; a cache no live build names
  stays reclaimable (`40f15f3`, `11a609c`).
- A candidate directory the scan recognises by its contents (a
  `CACHEDIR.TAG`, for one) is measured before it is planned (bd-3rlm). It
  carried only the size of its immediate files: two candidates planned at
  4 KiB each freed 2.5 GB, so the pass met its byte target only on paper,
  kept choosing, and reported the paper size as freed (`122d355`).
- `sbh update --rollback` verifies a snapshot before it replaces the
  installed binary (#35). Each snapshot records its size and SHA-256 when it
  is taken, and rollback checks the private copy it is about to publish, so
  a missing, symlinked, resized or corrupted snapshot is refused and the
  installed binary is left as it is (`972f8f8`, `b021028`, `d560b32`,
  `bed564e`).
- sbh no longer treats a candidate as "open" because its own scanner was
  still walking it. The open-file sweep and the active-reference index
  counted sbh's own directory handles, so a candidate examined or dispatched
  while the scan was still in progress was vetoed or skipped, backed off, and
  its mount could sit idle for a whole rescan interval (90 s by default) with
  space to reclaim. sbh's own regular files and every other process's
  handles still count. In a Linux container the reclaim end-to-end test that
  hit this passed 6 of 6 runs with the fix against 4 of 6 and 5 of 6 without,
  and the quarantine-drain test, which had failed in every container run,
  passed 6 of 6 (`add621c`, `6725772`).
- Linux: a watch-coverage rebuild whose worker is stuck in a kernel call (a
  hung network mount under a scan root) no longer leaves earlier coverage
  trusted indefinitely (#30). After 30 s the rebuild is treated as failed,
  every root is marked dirty and the index generation is bumped, and that
  repeats every 30 s while the worker stays stuck (`d90bb12`).
- The predictive rescue no longer releases ballast and cleans up on a mostly
  empty disk (#29). Its second, "corroborating" runway was the first forecast
  rescaled after the conformal correction had already shortened it. It is now
  the measured free bytes at the median rate of the intervals that consumed
  space; intervals that freed space no longer count as consumption
  (`f970594`).
- Linux: a damaged ballast slot is repaired where a seccomp filter blocks
  `openat2`, as systemd's `RestrictSUIDSGID=` does (#28). Repair now falls
  back the way confined deletion has since v0.7.2: `openat` plus a mount-ID
  check, which still refuses a file bind-mounted onto the slot (`864adf2`).
- A host whose deletions reclaim nothing (dry-run, observe mode, or every
  candidate failing, as under `RestrictSUIDSGID=` with 0.7.1) now backs off
  its rescans (#36). The empty-pass streak never grew past one, so such a
  host rescanned at the base interval for as long as it lasted (`fa3837e`).
- A confident prediction that a mount is about to turn red gets its scan
  (bd-lihi). The prediction escalates the mount while it is still Green, so
  a Green maintenance walk already in flight could finish empty at the same
  level, park the mount and consume the prediction's wake. A maintenance walk
  or event-scoped pass that comes back empty no longer parks a mount that is
  reclaiming (`f0dd99c`).
- `sbh lease run` no longer stops a live build when part of its target cannot
  be measured (bd-am3p). A directory replaced by a file mid-walk (ENOTDIR) or
  a directory the watchdog cannot read (EACCES/EPERM, such as the mode-000
  directories permission tests leave under `target/tmp`) made the lease
  "invalid" and killed the build's process group. Those parts now go
  uncounted for that round. A replaced or symlinked target still stops the
  build, as does any other error (`49f8ea0`).
- Deletion now refuses a candidate that holds a Git repository or a
  `.sbh-protect` marker at any depth (bd-jydu). Every containment check
  stopped three levels below the candidate, so a clone deeper inside an
  agent's temp tree could be deleted. Below that depth the executor counts
  real repositories (a `.git` directory, or a `gitdir:` file such as a linked
  worktree), not uv's empty `.git` marker or a cargo git checkout. The walk
  is bounded at 250k directories and refuses the candidate when that runs
  out; the largest real caches measured opened 54k (`7f229fd`).

- An idle daemon no longer spends 10-46% of a core rescanning a busy temp
  root with nothing to reclaim (bd-os02). A pass cut short inside the priority
  pre-scan skipped the pass accounting, so the empty-pass cooldown never armed
  and a large `$TMPDIR` was rescanned every ~20 s at the CPU-budget ceiling;
  such passes are now paced like any other. Ancestor `.sbh-protect` probes are
  remembered within a pass, the quarantine sweep reads its records once
  instead of three or four times, and macOS caches the firmlink table
  (`9e0119e`, `4c4788e`).

- macOS: the launchd daemon runs at `ProcessType=Standard`, `Nice=5` instead
  of `Background`, `Nice=19`. macOS schedules by priority rather than by
  share, so under a saturated CPU a background or Nice 19 daemon got no time
  at all: on a Mac at load ~700 sbh wrote no state for 40 minutes and a
  four-entry scan took over half an hour. sbh's CPU budget and scan duty
  cycle still bound what it takes. Reinstall the service
  (`sudo sbh install --launchd --scope system`) to pick it up.
- A mount that is idle at Yellow with nothing left to reclaim now rebuilds
  its emptied ballast reserve (bd-7spb). Replenishing had waited for Green,
  which a large volume running hot may not see for days; provisioning still
  keeps free space above the Orange floor, so a refill cannot itself
  trigger a release.
- Linux: `sbh update` restarts the service with the new binary when sbh runs
  from outside `/usr/local/bin` and `/usr/bin` (for example `~/.local/bin`).
  It had applied the update, then exited 2 with "could not locate sbh
  binary" and left the service on the old binary (#35).

## v0.7.2 **[release]**

Compare: [`v0.7.1...v0.7.2`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.1...v0.7.2)

A fix release. Under a systemd unit with `RestrictSUIDSGID=`, sbh 0.7.0 and
0.7.1 could not delete anything; v0.7.2 can. It also stops treating a
directory as build output on a `*-target` name alone (#34).

### Upgrade note: hosts with an `openat2` workaround

- If a host runs sbh with a drop-in that sets `RestrictSUIDSGID=false` to work
  around the failure below, remove the drop-in after upgrading to v0.7.2.

### Known limitations

- The `openat2()` fallback below needs `statx` mount IDs (Linux 5.8 and
  later). On an older kernel, deletion and quarantine purge still fail closed
  (issue #28).
- In-place repair of a ballast file with a damaged header has no fallback.
  Under `RestrictSUIDSGID=`, or on a kernel without `openat2()` (before 5.6),
  that repair fails and leaves the file as it is; the file can still be
  released by the ordinary pressure path.

### Fixed — safety and reclaim under a hardened systemd unit

- Every deletion failed with "Function not implemented (os error 38)" when the
  sbh unit sets `RestrictSUIDSGID=`: systemd's seccomp filter for it returns
  `ENOSYS` for `openat2()`, which sbh 0.7.x used, failing closed, to open each
  directory without crossing a mount. The open now falls back to
  `openat(O_NOFOLLOW)` and keeps the directory only when `statx` reports the
  parent's own mount ID, so a bind mount is still refused; a kernel without
  mount IDs still fails closed (`329e75f`). On trj and vmi1227854 no deletion
  had succeeded since 0.7.1.

### Added

- Optional absolute free-space floors per pressure level:
  `pressure.green_min_free_bytes`, `yellow_min_free_bytes`,
  `orange_min_free_bytes` and `red_min_free_bytes`. A level's threshold becomes
  the smaller of its percentage and its floor, so a large volume is not called
  pressured at a low percentage that still leaves plenty of space. Off by
  default (all zero); when set, all four must be given in descending order
  (`eba87f2`).

### Fixed

- Safety: a directory named `<prefix>-target` or `<prefix>_target` is treated
  as build output only when it carries cargo's own root markers (a validated
  `CACHEDIR.TAG`, `.rustc_info.json`, or a `debug/`, `release/`,
  `.fingerprint/`, `deps/` or `incremental/` directory). On the name alone,
  the classifier nominated such directories, and the source-tree floor let
  them through, so fixtures deliberately named `invalid_target` and
  `ambient-target` inside non-git release-evidence trees were deleted
  (`0d9a52f`; issue #34). Exact names (`target`, `node_modules`, ...) and the
  `.rch-target-*` / `target-*` forms are unchanged; a real stranded
  `CARGO_TARGET_DIR` keeps its markers and stays reclaimable.
- A mount on the same filesystem as another (folded onto it, sharing its
  ballast pool) kept its own ballast release state when it was the pressured
  mount. That state was never saved, so a restart released the same shortfall
  again, and every state write reset it. With both mounts pressured the pool
  could drain completely where three of five files were enough. Release
  history, cooldowns and the floor flag are now kept under the pool's own
  mount (`2c2f99f`).
- `sbh status`, `sbh doctor`, `sbh ballast` and the TUI read a configured
  `paths.ballast_dir` that is a symlink through to its target, as the daemon
  already did. With an alias configured, `sbh status` had reported a
  provisioned reserve as indeterminate, with every file unreadable
  (`8818aa4`).
- When the active-lease watchdog stops a build, its log line and error name
  the reason, including the I/O error from inspecting the target, instead of
  only "invalid" (`dd11f40`).

## v0.7.1 **[release]**

Compare: [`v0.7.0...v0.7.1`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.7.0...v0.7.1)

### Upgrade note: source trees under `scanner.root_paths`

- This applies to v0.7.0 as well. If a scan root contains Git repositories,
  sbh reclaims untracked build output inside them, as the v0.6.24 release
  did. Since v0.7.0 it also asks Git what is tracked and keeps that; a root
  daemon asks as the repository's owner.
- Builds of `main` made between 2026-10-05 and 2026-10-08 also report
  `0.6.24`, and under a root daemon they kept every in-repo candidate,
  because that query failed with "dubious ownership". A host running one of
  those will see reclaiming inside repositories resume when it upgrades.
- If source trees must never be cleaned, remove them from `root_paths`, or
  mark them with `.sbh-protect`, before upgrading.

### Fixed — safety: tracked Git content on case-insensitive filesystems

- Tracked Git content is matched without regard to case. On a
  case-insensitive filesystem (the macOS default) a tracked directory whose
  on-disk case differs from the Git index, such as a tracked `Build/` renamed
  to `build/`, read as untracked, so the tracked-content veto did not protect
  it. On a case-sensitive filesystem this can keep an untracked `build/`
  beside a tracked `Build/`, which errs toward keeping (`1100bad`).

### Changed

- macOS: `sbh status` warns, and `sbh doctor --system` fails a
  `reclaim.privilege` check, when the sbh that reclaims is not root. A
  user-scope sbh there refuses every candidate it must walk and every
  candidate of 100 MB or more, so almost nothing is reclaimed; that has been
  so since before v0.7.0 and was not reported. The remedy is a system
  LaunchDaemon: `sudo sbh install --launchd --scope system` (`01d8780`).
- A deletion batch aborted because the open-file or process scan was
  incomplete is logged as `SBH-3005` and names its cause: no root, or a scan
  that could not read every process within its limits. It had been logged as
  `SBH-3003`, which the catalog gives to a closed daemon channel (`c82411e`;
  issue #27).
- `[profile.release]` says `opt-level = 3`. v0.7.0's binaries were already
  built that way through an environment override; the profile had still said
  `"z"` (`1d2b3da`).

## v0.7.0 **[release]**

Compare: [`v0.6.24...v0.7.0`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.24...v0.7.0)

**Scope.** Everything on `main` since v0.6.24. A v0.6.25 was prepared on
2026-10-08 and never tagged or published (issue #26 held it); its entries are
included here. The minor version changes because two behaviours change for
existing Linux installs; read the upgrade notes first.

### Upgrade notes

- **Linux: sbh must run as root to reclaim by scanning.** The open-file,
  executable and memory-map sweeps now fail closed: if any process cannot be
  inspected, the scan is incomplete and every candidate is refused. A normal
  user cannot read root-owned processes, so a user-scope daemon, `sbh clean`
  and `sbh emergency` run without root free nothing. Ballast release still
  works. `sbh status` prints a warning and `sbh doctor --system` fails a
  `reclaim.privilege` check in that case. Install the daemon in system scope:
  `sudo sbh install --systemd --scope system` (`cb0125e`, `460661d`,
  `c49b533`, `a0b99c7`, `a795b8a`; issue #27).
- **Linux: deleting a directory tree needs `openat2(2)`.** Permanent deletion,
  quarantine purge and in-place ballast repair walk through verified directory
  handles and have no fallback on kernels older than 5.6 or where seccomp
  filters the call; there they refuse and keep the data (`57a8f79`, `405d585`,
  `d40d4bf`; issue #28).
- Saved scan evidence is revoked at every start, so expect reconciliation
  scans after the upgrade (`b50984c`).
- The default `scanner.root_paths` no longer lists `/data/tmp` outside Linux
  (`6545e88`).

### Security — a root daemon queries Git as the repository's owner

- **Security-relevant behaviour change.** The tracked-content check below
  ran `git ls-files` as root under the Linux system-scope daemon, and Git
  refuses a repository another user owns ("dubious ownership"), so every
  candidate in users' repositories was kept and none of their build output
  was reclaimed. A root daemon now runs that one query as the owner of the
  repository's Git directory, with that user's primary group and no
  supplementary groups, instead of trusting the repository's configuration as
  root. `git` is looked up only in root-owned directories and runs with a
  scrubbed environment, a 10 s deadline, bounded stderr and discovery pinned
  to the repository, and "untracked" requires Git's own unmatched-pathspec
  message. A symlinked `.git`, a malformed or swapped gitfile, mixed owners or
  a failed user lookup keeps the candidate (`c0281be`, `f494404`, `8ff4fc1`).

### Fixed — safety: what may be deleted

- Tracked Git content is kept. A deep repository or worktree subtree has no
  `.git` of its own, so one host deleted thirty tracked Lean `Lake/Build`
  source files. A candidate under a repository now passes only if
  `git ls-files --error-unmatch` finds nothing tracked in it; missing Git or
  a failed query keeps it. `.lean` counts as source (`2c54bfe`).
- Permanent deletion goes through verified directory handles and refuses a
  replaced root or parent and any nested mount. Only directory modes of Go
  and Cargo caches are widened, and an unreadable directory is refused rather
  than chmodded open. A refusal can leave a tree partly removed (`57a8f79`).
- The planner no longer picks a parent whose vetoed or suspended child is in
  the same batch, nor a child or alias of a vetoed entry. One directory seen
  under two spellings counts once toward the target and inherits a veto placed
  on either (`3cf1a01`, `8450490`).
- The executor rechecks a category's regret suspension just before each
  delete or quarantine, so candidates queued before an alarm are skipped
  (`category_suspended`) instead of deleted (`08cd42f`).
- Regret evidence: a recreation first seen after its window expired, and a
  path that could not be inspected, are "unknown" instead of a regret or a
  clean result; each window starts when that item's unlink completes and is
  timed at the observation, not the tick start (`2cea9f6`, `5577f70`,
  `c034e7e`, `f3194fd`).
- A filesystem event inside or above an indexed candidate clears its saved
  score, so it is rescanned before a pressure pass can replay it; evidence
  from before a restart is revoked (`9e3c42e`, `7146953`, `b50984c`).
- Cache evidence needs an exact `CACHEDIR.TAG` regular file with the valid
  signature. Any-case names, symlinks and special files no longer count, and a
  FIFO of that name can no longer block a scanner worker (`6404e2e`).
- Quarantine moves and restores use opened directory handles and recheck the
  source and parent; a swapped source or parent, or a candidate whose parent
  lies inside the store, is refused. Purge removes records through the locked
  store handle, and a drain skips an entry whose record changed between
  selection and locking (`1f17acf`, `e906896`, `e9775e6`).

### Fixed — Linux process and mount inspection

- The open-file sweep skipped processes whose descriptors it could not read
  and still reported a complete scan; a running program with an unreadable or
  non-UTF-8 name was dropped from the executable query; unreadable maps files
  were skipped. All three now mark the scan incomplete, within caps of 262,144
  descriptors and 64 MiB of maps (`cb0125e`, `460661d`, `c49b533`,
  `a0b99c7`). See the upgrade notes for what this means without root.
- `anon_inode:` and `socket:[N]` rows in `/proc/<pid>/maps` are mappings of no
  file. They were rejected as malformed, so on Ubuntu, where systemd-networkd
  maps BPF maps, a root daemon's coverage was incomplete and it reclaimed
  nothing (`179c0e7`; issue #25).
- A live directory literally named `... (deleted)` is no longer mistaken for
  an unlinked file (`c49b533`).
- One non-UTF-8 mount name made reading the mount table fail and disabled all
  pressure readings; the table is parsed as bytes. A malformed row is now an
  error for the whole table rather than a skipped line (`c3dc95a`).
- Capacity followed symlinks while the mount, type and RAM-backed lookups used
  the unresolved path, so a link into tmpfs mixed tmpfs capacity with the
  parent disk's identity. Paths are canonicalized first (`0f17092`,
  `6ae1a97`).

### Fixed — pressure readings and the daemon

- A cached reading is bound to its mount's device, type and resolved path,
  and a slow older probe cannot replace a newer one (`5217550`).
- macOS: name, counters and read-only flag come from one `statfs`; startup
  memory pressure is the kernel's level, not a Critical guess that blocked the
  first scan (`a62d895`, `f457e62`).
- macOS: a path on an external volume is measured on that volume. `a62d895`
  had attributed every `/Volumes/*` path to the Data volume, so Data pressure
  could delete on an external disk. Firmlinks and `synthetic.conf` links now
  resolve to a fixed point and mount points are compared in the same spelling
  (`8c6bde5`, `18992f7`, `a50eb77`; issue #26).
- Under Red or Critical with nothing reclaimable, passes that always timed
  out never counted as empty and rescanned about every 20 s; runs of them now
  reach terminal idle (`6545e88`).
- After a write failure a mount resumes reclaiming once a probe write
  succeeds, not once free space recovers (`e450990`); a late empty result no
  longer idles a mount that has since escalated (`c3f32d1`).
- A build lease is no longer judged invalid, killing its build (exit 143),
  when a file vanishes during the size walk (`4280e87`).
- Control socket: excess clients are refused without stalling the listener,
  each read or write has one overall deadline, malformed arguments are
  rejected (a bad ballast `mount` had meant every pool), and a restart no
  longer unlinks a live daemon's socket (`6259b9d`, `26bbf82`, `e92a9e6`).
- Forecast calibration: a full pending window now defers new forecasts
  instead of evicting unscored ones, and with too few samples the lower bound
  is 0 rather than derived from the worst past miss (`2759874`, `cb67d7d`).
- Logger: shutdown and the JSONL mirror toggle no longer block on a full
  queue, and shutdown waits at most 5 s for a writer stuck in I/O (`ac88f2c`,
  `6d12d55`).

### Fixed — scanning and event coverage

- Pressure scans rotate which root goes first; a bounded pass that always
  began with the dirtiest root never reached the rest (`218ecec`).
- The index drops a rebuilt path's old inode (stale identities piled up as
  high-scoring candidates); checkpoints use an exclusive temp file, fsync
  and a 64 MiB / 100,000-record cap (`000c854`, `a777d4a`).
- Linux inotify coverage decayed silently: moved-in trees got only a
  top-level watch, removed directories kept using the watch budget, and a
  failed startup never retried. Topology changes now trigger a bounded,
  background watch rebuild that keeps the old watches until it succeeds, and
  draining and watch retirement share a 50 ms budget per tick (`254f386`,
  `0870b65`, `6516db4`, `d601c4a`, `32e5cae`, `175c131`, `fc2d456`).
- A configured root that does not exist was a permanent coverage gap that
  caused repeated repair planning. Absent roots are tracked separately and
  rechecked every 30 s (`9d0c040`). macOS: a symlinked root such as `/tmp`
  gets FSEvents coverage (`6545e88`).
- Prescan reads each root in resumable slices and keeps unfinished reads
  across passes, with at most four roots in progress; its checkpoint is
  versioned, checksummed and holds non-UTF-8 paths (`ef580f0`, `3d389a5`,
  `97970d5`, `73eecab`).

### Fixed — quarantine and ballast

- Quarantine uses the deepest configured root on the candidate's own
  filesystem; purge walks the recorded payload by descriptor instead of
  `remove_dir_all`, entering no symlinked directory, other filesystem or
  bind mount, and keeps the record if refused (`cf4d1fc`, `405d585`).
- Batch drains share a step budget per call, so a large entry is purged over
  several sweeps and stays recorded meanwhile; a restore after a partial purge
  returns what remains (`d0181ae`).
- Ballast on ZFS: a new file was written, then unlinked, on every pass,
  because ZFS reports a file's blocks only after its transaction group syncs
  and the block count was checked straight after `fsync`. A payload written in
  full is now accepted on the completed write; block coverage is still checked
  on every later pass. An under-allocated creation ends the batch instead of
  repeating the write for each remaining file (`ce6b871`; issue #26).
- Ballast status counts only allocated, releasable reserve and finds pools
  configured through a symlink; surplus left by a lowered or disabled target
  stays releasable (`d8f3f2b`, `60b5624`, `9f0cd3f`, `3c89dfe`, `2b6e438`).
- Release counts observed depletion, not never-filled slots, so a partial
  pool helps at Orange/Red, not only at Critical; the credit survives
  restarts in `state.json` (`a6639f1`, `b7891ea`).
- Maintenance checks pools by bytes, not file count; repair works in place
  and keeps the file on failure; new files are created `O_EXCL` through a
  descriptor (`5503121`, `d40d4bf`, `5df350b`, `0644d3a`).
- A child holding an inherited lock descriptor no longer keeps the
  quarantine store or an adopted pool busy (`6b8cc2e`, `99746d9`).

### Changed

- With a byte target, the planner also tries lower-loss sets that still cover
  the target and drops redundant items, instead of one large risky item that
  overshoots (`221e1c5`).
- Imminent exhaustion is acted on even with over half the disk free when
  the calibrated historical rate agrees (`99cb919`).
- A config reload applies regret settings without a restart; pending watches
  keep their window and active suspensions are never shortened (`114515d`).
- Dependencies: the TUI crates come from crates.io (`ftui` 0.6.0) instead of
  a git tag; semver-compatible lockfile refreshes; `sbh_mach`'s Apple-only
  dependencies are macOS-only (`5d77619`, `115b199`, `7dbb3c4`).

### Known limitations

- Linux without root, and Linux without `openat2`: see the upgrade notes
  (issues #27, #28).
- macOS: a user-scope sbh (the default LaunchAgent install) refuses every
  walked candidate and every candidate of 100 MB or more, because it cannot
  see other users' processes. This predates this release (bead `bd-0nx9`).
- Ballast on a filesystem whose settled block count stays below the file
  size: such files fail verification on every pass and are rewritten in
  place each time. Not observed; inferred for some raidz geometries.
- The predictive rescue's two runways are derived from the same corrected
  forecast, so under steady writes it can release ballast and run a
  Green-level cleanup on a mostly empty disk. Scoring vetoes still apply
  (issue #29).
- The tracked-content query finds `git` only in fixed system directories
  (`/usr/local/bin`, `/usr/bin`, `/bin`, `/run/current-system/sw/bin`, plus
  the Homebrew and Linuxbrew prefixes for a non-root daemon); where `git`
  lives only elsewhere, such as a per-user Nix profile, candidates inside
  repositories are kept.

## v0.6.24 **[release]**

Compare: [`v0.6.23...v0.6.24`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.23...v0.6.24)

### Fixed — no more dispatching candidates the executor always refuses

- The scorer approved directories that the executor's source-tree floor and
  source-file check refuse every time: one host logged 902 refused plans in
  an hour, another backed off 58 times at Critical pressure because those
  passes "reclaimed nothing", and the scan index re-dispatched them on every
  pass. Both checks now also run at the end of the scorer's veto chain (the
  source-file check bounded to 4096 entries there); the executor keeps its
  own unbounded checks, so nothing becomes deletable that was not before
  (`75ad60a`).

## v0.6.23 **[release]**

Compare: [`v0.6.22...v0.6.23`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.22...v0.6.23)

### Reverted — the rch job TMPDIR rule (v0.6.21, v0.6.22)

- Neither release reclaimed a single `.rch-tmp`. With the scorer and the
  sacred layer past, the executor still refused every one: its source-tree
  floor, nested-`.git`, Cargo-manifest and source-file checks all match the
  test fixtures that live in a job TMPDIR, and those fail-closed layers
  exist because sbh once destroyed real working trees. Meanwhile each pass
  spent large idle probes and containment walks on candidates that could
  never be deleted. The code is back to v0.6.20's (`d1db715`). rch, which
  owns that directory and already prunes children idle >24 h, is the right
  place to sweep projects that stop receiving jobs.

## v0.6.22 **[release]**

Compare: [`v0.6.21...v0.6.22`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.21...v0.6.22)

### Fixed — idle rch job TMPDIRs are no longer protected by test fixtures

- v0.6.21's `.rch-tmp` rule reclaimed nothing: tests leave `git init`
  repos and SQLite files in their TMPDIR, which matched the built-in
  sacred markers, and the largest dirs exceeded the containment walk's
  directory bound. For a `.rch-tmp` (which rch itself prunes after 24 h,
  and which sbh only nominates once its whole tree is that idle) the
  built-in test-fixture markers (`.git/`, `.beads/`, `beads.db*`, `*.db*`,
  `*.sqlite*`) are no longer consulted. `.sbh-protect` markers, user
  `protected_paths` / `sacred.toml` and the built-in secret stores
  (`.ssh/`, `.gnupg/`, `.config/age/`) still protect it, and a walk that
  cannot finish still fails closed (`95724d8`).
- **Did not reclaim anything either:** the executor's source-tree and
  nested-`.git` checks refused every `.rch-tmp`; reverted in v0.6.23.

## v0.6.21 **[release]**

Compare: [`v0.6.20...v0.6.21`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.20...v0.6.21)

### Added — idle rch job TMPDIRs are reclaimed

- rch points every job's TMPDIR at `<project>/.rch-tmp` and prunes it only
  when the next job for that project arrives, so projects that stop getting
  jobs keep every leaked test tempdir: one host held ~13 GB in idle
  `.rch-tmp` dirs, one with 315k entries idle for five days. sbh kept each
  tiny child and re-scored all of them on every pre-scan cycle (a full CPU
  slice per project). The whole `.rch-tmp` is now the reclaim unit (rch
  recreates it per job), vetoed until nothing in it has been written for
  rch's own 24 h prune floor (`d8d5e42`).
- **Not effective yet:** after rollout no host reclaimed a `.rch-tmp`. The
  sacred-path layer still protects every one observed, because leaked test
  fixtures inside match the built-in `*.db`, `*.sqlite` and `.git/` markers,
  and the largest exceed the containment scan's 50k-directory bound (which
  fails closed). Whether idle rch job TMPDIRs may override those built-in
  markers is an open policy decision.

## v0.6.20 **[release]**

Compare: [`v0.6.19...v0.6.20`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.19...v0.6.20)

### Changed — the behavior matrix's scan posture sets the scanner's CPU pace

- The matrix's scan posture was only a label (just `skip` was honoured), so
  at Yellow through Red with healthy memory the "aggressive" scanner ran
  exactly like a Green one; at Orange one host's priority pre-scan stopped
  on the CPU budget ~150 times an hour. `aggressive` now paces at twice
  `telemetry.cpu_budget_pct` (at most one core), `light` and
  `definite_only` (memory pressure) at half. Critical disk pressure stays
  unpaced; `definite_only` does not yet restrict which paths are walked
  (`6ebd3a3`).

## v0.6.19 **[release]**

Compare: [`v0.6.18...v0.6.19`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.18...v0.6.19)

### Added — abandoned `mktemp` scratch in temp trees is reclaimable

- Directories made by `mktemp -d -t <prefix>.XXXXXXXX` matched no name
  pattern, so sbh never nominated them: one host at Critical pressure
  reported "nothing to reclaim" while 14 idle `fsfs-quickstart.*` test
  dirs held 53 GB. A directory under a temp tree named
  `<prefix>.<6-16 random alphanumerics mixing upper and lower case>` is
  now temp scratch, unless a directory between it and the temp root is a
  project (`.git`, `Cargo.toml`, `package.json`, `pyproject.toml`,
  `go.mod`). Digit-free suffixes with a run of four or more lowercase
  letters are words (`com.apple.WindowManager` in a macOS `$TMPDIR`) and
  do not count. The whole-tree idle age and open-file checks still apply
  (`4cb4c54`, `8136b30`).

## v0.6.18 **[release]**

Compare: [`v0.6.17...v0.6.18`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.17...v0.6.18)

### Fixed — reported and planned sizes are measured, not a 100 MiB placeholder

- The priority pre-scan recorded candidates in its index at the 100 MiB
  nomination placeholder, so every later replay dispatched and reported
  that size: in 12 hours one host logged 361 deletions and 17.9 GB "freed",
  all of it the placeholder (171 deletions at exactly 100 MiB) for a few
  megabytes of tiny `node_modules`, and the reclaim byte target counted it
  as progress. (The release commit's "73 GB in 12 hours" came from a query
  whose time filter matched a much longer window.)
  The index now records the measured size, and records written by earlier
  versions are re-measured when replayed (`e4c33d4`).

## v0.6.17 **[release]**

Compare: [`v0.6.16...v0.6.17`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.16...v0.6.17)

### Fixed — Linux: the memory-map check no longer burns a core on big hosts

- Every process's `/proc/<pid>/maps` is read once per 30 seconds and shared
  by all scan roots, instead of once per root on almost every pass. On a
  host with ~2,400 processes one sweep costs ~6 CPU-seconds, and the
  scanner was running at a full core (`b5587bf`).

## v0.6.16 **[release]**

Compare: [`v0.6.15...v0.6.16`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.15...v0.6.16)

### Fixed — a scan pass can no longer run away inside one directory

- Sacred-pattern regexes are compiled once and reused. Every protection
  check recompiled the whole catalog's patterns, for every candidate.
- The priority pre-scan checks its CPU and time limits before each
  candidate. One directory with dozens of candidates, each taking seconds
  to prove protected, held a pass at most of a core for 16+ minutes past
  its budget (`d55310b`).

## v0.6.15 **[release]**

Compare: [`v0.6.14...v0.6.15`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.14...v0.6.15)

### Changed — the daemon gets enough CPU to finish a scan

- The generated systemd unit caps sbh at one core (`CPUQuota=100%`) with the
  lowest CPU weight (`CPUWeight=1`) instead of 10% of one core. The 10% cap
  throttled the fleet in nearly every scheduling period, so on a full host
  every scan timed out; builds still win whenever cores are busy
  (`0ce785a`).
- A routine scan waits until the daemon's CPU budget is nearly full before
  starting, so each pass gets a real slice instead of stopping after a
  handful of entries. Average CPU use is unchanged (`9987a36`).

## v0.6.14 **[release]**

Compare: [`v0.6.13...v0.6.14`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.13...v0.6.14)

### Fixed — macOS ballast

- Ballast files on macOS really reserve their space. APFS does not reliably
  turn a preallocation into allocated blocks (it fails outright on some
  volumes and leaves the file mostly sparse on others), so a Mac's ballast
  pool could never be provisioned. The file is now filled with zeros when
  preallocation falls short (`d295843`). No change on Linux.

## v0.6.13 **[release]**

Compare: [`v0.6.12...v0.6.13`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.12...v0.6.13)

### Fixed — safety

- Name rules for agent scratch directories (`cass_*`, `frankenterm-*`,
  `frankentui-*`, `pi_agent_*`, `claude-*`, ...) apply only to a directory
  created directly in a temp root. Matching a name anywhere had removed a
  backup folder, checked-in fuzz corpora inside git clones and rch run
  mirrors. Build-artifact rules (targets, `node_modules`, caches) are
  unchanged (`8b1b728`).

## v0.6.12 **[release]**

Compare: [`v0.6.11...v0.6.12`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.11...v0.6.12)

### Fixed — safety

- Claude Code's own directories are never reclaimed whole: the per-user
  session root `claude-<uid>` (every live session's scratchpads and task
  output) and `claude-mcp-browser-bridge-*`. The broad `claude-` rule
  nominated them; a Mac deleted the bridge directory and tried the session
  root three times, stopped only by the open-file check. Agent scratch dirs
  and artifacts inside a scratchpad stay reclaimable (`f04a9b0`).
- A walked directory about to be deleted is always checked for running
  executables, memory maps and open files. Its recorded size was only its
  immediate files, so a large build directory looked tiny and skipped those
  checks, the only guard for a binary a process is running (`f04a9b0`).
- `state.json` is written world-readable whatever the daemon's umask, so
  non-root `sbh status` can always read it (`00b858a`).

## v0.6.11 **[release]**

Compare: [`v0.6.10...v0.6.11`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.10...v0.6.11)

### Fixed

- `~/.cargo/registry` and `~/.cargo/git` are never reclaimed as a whole;
  the stores inside them (`registry/{cache,src,index}`, `git/{checkouts,db}`)
  are. rch's per-job cargo home symlinks those roots, so removing one broke
  every crates.io download on that worker (hz4: a release lost 33 minutes)
  (`6417f0b`).
- The executor's open-file refusal now matches candidates spelled through a
  symlink. It compared the spelled path against resolved open-file paths, so
  on macOS nothing under `/var/tmp` or `$TMPDIR` could ever be refused as
  open (`94e2fb3`).
- A configured root that is itself a symlink is walked. On macOS the default
  `/tmp` (a link to `/private/tmp`) was skipped silently, so the daemon never
  saw stale build output there (`94e2fb3`).

## v0.6.10 **[release]**

Compare: [`v0.6.9...v0.6.10`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.9...v0.6.10)

### Fixed — macOS scans no longer stall in the memory-map probe

- The active-reference memory-map check walks only file-backed regions
  (`PROC_PIDREGIONPATHINFO2`) instead of every region of every process. On
  a Mac with ~900 processes the old walk took 9-12 s per scan root, often
  timed out (reporting "incomplete" anyway), and ran once per root, so a
  pass could spend its whole CPU budget before scanning anything ("scan
  budget reached (1 entries, 0 candidates, 54.2s)"). Now 0.2-0.4 s per root
  with identical results (`ebf65ee`). No change on Linux.

## v0.6.9 **[release]**

Compare: [`v0.6.8...v0.6.9`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.8...v0.6.9)

### Added — macOS scans the per-user temp dir

- The daemon also scans `$TMPDIR` (`/var/folders/<x>/<y>/T`), where cargo
  test tempdirs and most tools write. The default roots `/tmp` and
  `/var/tmp` resolve to `/private/...` on macOS and never reached it, so a
  full Mac reported nothing to reclaim while that directory went unvisited.
  It is added at load unless a configured root already is, contains, or lies
  inside it; `scanner.include_user_temp_dir = false` opts out. No effect on
  other platforms (`95cc829`).

### Changed

- `clippy -D warnings` passes on macOS; macOS-only code had never been
  linted. No behavior change (`1312548`).

## v0.6.8 **[release]**

Compare: [`v0.6.7...v0.6.8`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.7...v0.6.8)

### Fixed — service repairs keep the unit's config and never run a dev build

- `sbh service reinstall-unit`, `sbh bootstrap` and the install-time repair
  keep the unit's `--config` (and other `ExecStart` arguments). They reset
  the command to plain `daemon`, so a fleet unit running with
  `--config /root/.config/sbh/config.toml` fell back to a stale
  `/etc/sbh/config.toml` after a repair (`84ea6f2`).
- A service repair refuses to point the unit at a binary outside an install
  location (`/usr/local/bin`, `/usr/bin`, Homebrew, `~/.local/bin`,
  `~/.cargo/bin`). A test run as root on a build worker had rewritten that
  host's production unit to run the worker's debug build (`84ea6f2`).
- `sbh bootstrap` honors the `SBH_TEST_MODE` + `SBH_SYSTEMD_UNIT_DIR` fixture
  override when it scans for units, as `doctor --service` already did
  (`84ea6f2`).

### Tests

- Two load-sensitive tests no longer fail on busy build workers: the pre-scan
  resume test asserts on the cursor (an index replay batch legitimately
  precedes the pre-scan's), and the `proof_harness` micro-benchmarks bound
  the median rather than the single slowest sample (`ad390fd`, `5bb5416`).

## v0.6.7 **[release]**

Compare: [`v0.6.6...v0.6.7`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.6...v0.6.7)

### Fixed

- Within one scan pass, no candidate *containing* an already dispatched tree
  is dispatched either. Only candidates inside a dispatched tree were dropped,
  so a pre-scan batch for `proj/target/debug` followed by a walk batch for
  `proj/target` could delete a `debug/` rebuilt in between; the containing
  tree now waits for the next pass (`405a15f`).
- The macOS temp-root check requires an absolute path of plain names; it
  accepted relative paths and skipped `..` components (`405a15f`).
- `scripts/dsr_release.sh` verifies a release with the binary for the release
  Mac's own architecture (`405a15f`).

## v0.6.6 **[release]**

Compare: [`v0.6.5...v0.6.6`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.5...v0.6.6)

### Changed — the executor spends its time deleting, not re-listing open files

- A complete open-file sweep is reused by the next batch while it started
  less than 20 s ago; a batch whose candidate root changed after the sweep
  began gets a fresh one. On css the sweep over thousands of agent
  processes took most of each 12-25 s batch, and 74% of batches start the
  moment the previous one ends (`4c834f2`).
- A plan the executor refuses entirely now backs its candidates off and names
  the reasons, instead of being re-proposed every pass (css: 10 of 27 batches)
  (`b3747eb`).

### Fixed — macOS

- The per-user temp dir `$TMPDIR` (`/var/folders/<xx>/<hash>/T`) is a temp
  root: build artifacts there are scored like those in `/tmp` instead of
  being held for review (`d74ed6d`).
- The library suite now passes natively on macOS (3028/3028, plus `sbh_mach`
  19/19); it had never run there. Host-dependent tests were made hermetic and
  README now describes the FSEvents backend that shipped in `864066f`.

### Changed — process I/O attribution

- Bounded sampling sweeps finish despite continuous PID churn (`f9a5d5e`), and
  I/O history snapshots persist across daemon restarts (`c5b5dd5`).

## v0.6.5 **[release]**

Compare: [`v0.6.4...v0.6.5`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.4...v0.6.5)

### Fixed — pressured hosts spent their scan budget re-proving the same trees

- A protected verdict proved by a real find (a `.db`, `.beads/`, WAL sidecar
  inside the tree) is kept while that find still exists, instead of being
  dropped whenever the busy tree's mtime changes. On css every pass re-walked
  ~8 active agent temp trees, hit the daemon CPU budget, and never reached the
  main walk (`245fc18`).
- The priority pre-scan plans and reports a directory at its measured size;
  it used a flat 100 MiB, so a 2 MiB cache was logged as 100 MiB freed
  (`245fc18`).
- The installed service's own ballast pool is never adopted as a "stranded"
  reserve by a process running with another config (a CLI or a test daemon).
  A test daemon running as root on a build worker had counted,
  and could release from, the production daemon's live 10 GiB pool (`56f6271`).
- **A tree is dispatched for deletion at most once per scan pass.** The
  pre-scan and the walk could both nominate it; the second batch arrived right
  after the first deletion, and a build that recreated the tree in between got
  the freed inode back, so the identity check passed and the rebuilt target was
  deleted too (`a219521`).
- Process I/O attribution history is bounded, persisted atomically and
  survives counter and clock resets; busy hosts are sampled fairly
  (`dec4a3e`, `e0741fc`).

### Changed — releases no longer involve GitHub Actions

- The GitHub workflows (`ci.yml`, `release.yml`, `cert-expiration.yml`) are
  deleted. Releases are `dsr build` from a clean tag worktree followed by
  `scripts/dsr_release.sh all X.Y.Z`: Developer ID signing with hardened
  runtime, notarization (must be `Accepted`), packaging and audit, manifest
  minisign, GitHub release upload and verification, and the Homebrew tap. The
  sign step refuses an expired certificate and warns 30 days ahead.
- **The Homebrew tap had been stuck at v0.6.0**: only the disabled Release
  workflow updated it, so v0.6.1–v0.6.3 never reached `brew`. It now serves
  v0.6.4, and the v0.6.4 darwin binaries are notarized
  (`spctl`: `accepted, source=Notarized Developer ID`).
- `sbh doctor --release` no longer checks GitHub secrets, workflow state or the
  cert-expiration workflow, and its setup plan no longer stores credentials as
  GitHub secrets; the JSON report drops `required_github_secrets`. The tap
  version check reads the version from the formula URL (the rendered formula
  has no `version` line, which made the check fail).

### Fixed

- A candidate whose protection check errors (for example a dead FUSE mount
  inside it) is remembered as protected until its verdict expires, instead of
  being re-probed and logged on every pass.

## v0.6.4 **[release]**

Compare: [`v0.6.3...v0.6.4`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.3...v0.6.4)

### Fixed

- **Agent session histories and cass data are built-in sacred** (`a446e2a`):
  `~/.claude`, `~/.codex`, `~/.gemini`, `~/.cass-memory`,
  `~/.local/share/coding-agent-search*` and the macOS cass Application Support /
  `Library/Caches/cass-*` trees are protected under any home, not only when an
  operator remembers to add them.
- **Executor reports the space deletions actually free** (`2df3347`): each
  unlink is measured with `statvfs` before and after; `bytes_freed` stays the
  estimate and `bytes_freed_observed` feeds the controller and the
  `observed_freed=` summary. Quarantine renames count as zero freed.
- **Emergency ballast release no longer blocks on pool locks** (`d556cc4`):
  release uses a nonblocking flock, refreshes slots under it and unlinks by
  directory handle after an identity check; gradual refill defers on
  contention instead of stalling the daemon.
- **Ballast provisioning fails closed on unknown headroom** (`c30a376`):
  every new file needs a fresh capacity reading; unknown, nonfinite or
  read-only readings stop allocation, and damaged reserves are kept when the
  replacement would cross the floor.
- FIFO release regressions are portable to macOS (`6d884a5`); emergency
  manager lint cleanup (`2c490aa`).
- An explicit `SBH_BUILD_GIT_SHA` wins over the enclosing checkout, so
  worktree/dsr builds embed the right sha (`a23f07a`).
- Real-daemon e2e scenarios run serially to stop timing flakes (`a32294f`).
- `sbh update` retries its staged-binary self-test while exec reports
  `Text file busy` (a descriptor briefly inherited by another thread's
  child) instead of aborting a good update (`003cd43`).
- Ballast tests no longer depend on how full the build host is; the rch
  pressure floors and the canary re-prove window are documented constants
  checked against the code (`53dca2e`, `ecab55c`).

## v0.6.3 **[release]**

Compare: [`v0.6.2...v0.6.3`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.2...v0.6.3)

### Fixed — the fleet kept filling while sbh held itself back (fleet audit 2026-09-24)

An audit of all 20 deployed hosts (sbh 0.6.2) found disks at 84–100% with the
daemon running but throttled or blind. Fixes, each with tests:

- **Policy ratchet** (`c825b75`): the drift alarm ignored
  `calibration_breach_action` and demoted Enforce fleets at every bursty Orange;
  recovery landed in Canary and a later fallback remembered Canary, so hosts sat
  at 10 deletions/hour for days (15/20 hosts). Drift now follows the breach
  action, the engine tracks the operator's intended mode, an automatic Canary
  re-proves itself back to it after 30 minutes, the canary budget counts executed
  deletions, and a failed state write at Red+ no longer demotes.
- **Ballast never helped** (`a1190e4`, `b5de9ce`): macOS pools resolved to the
  sealed read-only `/` and were always skipped; `ReadWritePaths=` bind mounts of
  one disk became separate pools that released nothing when the pressured entry
  was not the one holding files; ~126 GB of sbh's own ballast sat stranded in
  unmanaged `.sbh/ballast` dirs. Pools now follow `statfs`, fold per device, and
  adopt header-validated stranded files as reserve.
- **rch pools** (`c8af305`): active pools were vetoed until idle 168 h (never);
  from urgency 0.7 the idle floor is 60 min (pooled) / 30 min (per-job).
- **Reclaim to Green** (`09eccc2`), **symlink candidates vetoed at scoring**
  (`3ecc3e0`), **plan-time refusals attributed and backed off** (`2097add`),
  **opaque sizes floored only when truncated** (`90fc109`, no more fictional
  100 MiB deletions), **protected verdicts carried across passes** (`21dbe9a`,
  pre-scans no longer burn their CPU budget re-proving the same trees), and the
  **CLI reads the config the installed service runs** (`f2d3eeb`).
- **Open-file safety sweep** (`b2895d7`, `f8c8d53`): its 5 s wall-clock budget
  could not fit under the unit's `CPUQuota=10%` on a busy host, so every batch
  failed closed (css at 100%, SBH-3003 on every batch). The budget is 30 s, and
  an aborted batch now counts as skips, not deletion failures (no false
  SBH-2005 alarm, no index backoff for the host's load).
- **Growth attribution** (`03a401a`, `28e0865`): a mount at Red or worse for
  10 minutes gets an `SBH-2007` warning naming its largest directories, at
  most hourly.
- **Former user-scope reserves** (`ccf445e`, `aa75d80`): ballast left by an
  earlier user-scope install is adopted and credited before the active pool
  grows.
- `sbh config set` accepts arrays and inline tables (`95730d2`).

### Fixed — one stuck entry wedged the whole quarantine, permanently (`bd-quarantine-drain-fail-closed-7tun`)

`drain_expired` and `drain_oldest` propagated the first per-entry failure out of
their loop with `?`:

```rust
bytes = bytes.saturating_add(self.purge(&record.decision_id)?);
```

So a single entry that would not unlink — `EACCES`, `EBUSY`, `ENOTEMPTY`, an
immutable bit, a mountpoint underneath — aborted the entire batch and left every
remaining expired entry in place. That is not self-healing but self-perpetuating:
`records()` is sorted oldest-first and `sweep_quarantines` re-enters from the top
of that same list every 60 s, so the poison entry is always hit first and the
store never drains again, growing without bound while `sbh status` reads green.
The same shape made `drain_all`, `enforce_cap` and the Orange+ pressure drain
brittle — the paths that matter most on a filling disk.

- Drains are **best-effort per entry**. They return a `DrainOutcome`
  (`entries`, `bytes`, `failures`, `skipped_stuck`) instead of `(usize, u64)`,
  and `Err` now means only that the store itself is unreadable.
- A failed purge writes a `<decision-id>.stuck` sidecar next to the record
  (deliberately not `.json`, so `records()` cannot mistake it for one) carrying
  the failure count, first/last failure time and the error. The entry is then
  skipped for `STUCK_RETRY_SECS` (1 h) rather than retried every sweep, and is
  reported **once** per transition instead of once a minute. `purge` clears the
  sidecar whenever the entry finally goes, and `stuck_entries()` drops orphans.
- Pressure and `sbh emergency` use `drain_all`, which **ignores the cooldown**:
  when the disk is filling, one more `EBUSY` costs less than the space does.
- Stuck entries are now visible outside the journal: `sbh doctor --system` FAILs
  the new `quarantine.stuck` check naming the worst offender and its errno, and
  `sbh status` prints a `Quarantine:` warning block. It stays silent when there
  is nothing stuck, so normal output is unchanged. A version check is not a
  liveness check, and neither is a green status.

### Fixed — `config set` wrote a file the daemon never reads (`bd-config-set-wrong-path-3gp1`)

`sbh config set`, `sbh config reset` and `sbh tune --apply` resolved their target
with the raw per-user default (`Config::default_path`) while every reader —
`sbh config show`, `sbh config path`, `Config::load` — went through
`Config::resolve_config_path`, which prefers the system config for root. As root
on a host carrying `/etc/sbh/config.toml`, a `config set` therefore wrote
`~root/.config/sbh/config.toml`, reported success, exited 0, and changed nothing;
`config show` immediately afterwards still returned the old value. `config reset`
was worse still: it reported resetting a config it had never touched.

Writes now resolve through `Config::resolve_config_write_path`, which *is* the
read resolver rather than a copy that can drift from it again. `--config` and
`SBH_CONFIG` continue to win, non-root behaviour is unchanged, and both commands
now report the chosen file **and why** (`path_source` and `reason` in JSON),
warning when a shadowed per-user config will keep overriding for non-root runs.

### Fixed — the crate's test target did not build on macOS

`system_temp_base()` was `#[cfg(target_os = "linux")]` but
`clean_quarantines_at_green_and_undo_restores_the_target` is not gated to Linux
and calls it, so `cargo check --all-targets` failed on the Mac. Added the
non-Linux arm (`/private/tmp`, already the canonical form these tests compare
against) rather than gating the test away.

## v0.6.2 **[release]**

Compare: [`v0.6.1...HEAD`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.1...HEAD)

### Fixed — the scan pass budget: sbh reclaimed nothing on any host with a large tree

Measured on hz1, vmi1167313 and vmi1156319, every pass of an "active, healthy"
0.6.x daemon ended:

```
[SBH-SCANNER] priority pre-scan budget reached (0.7s) — cancelling scan pass
[SBH-SCANNER] scan complete: 0 entries, 0 candidates, 0.7s (timed out)
```

Four defects compounded into a scanner that burned its CPU quota and reclaimed
nothing while the disks filled.

- **The CPU budget was converted into a wall deadline with a worst-case model
  (`src/daemon/cpu_budget.rs`, `src/daemon/loop_main.rs`).**
  `CpuBudget::pass_allowance` returned `available_cpu_secs / scanner.parallelism`
  *as wall time*, i.e. assuming every walker thread pegs a core for the whole
  pass, and the scanner then took `min(scan_time_budget_secs, that)`. Because
  the token bucket is clamped to its burst (5 CPU-seconds), that gave every
  discretionary pass a **hard wall ceiling of `burst / parallelism`** — 0.62 s
  at the default `parallelism = cores / 2` on a 16-core host, 0.71 s on 14
  cores — which no amount of idling could raise, and which silently overrode
  the configured `scan_time_budget_secs = 900`. The model was wrong twice over:
  a directory walk is I/O- and syscall-bound, and the priority pre-scan that
  the deadline actually killed is single-threaded. It is now
  `CpuBudget::pass_cpu_allowance`, a CPU-second allowance charged against the
  pass's **measured** rusage delta by the new `PassCpuGuard`. The documented
  bound (`pct/100 * w + burst` over any window `w`) is unchanged and now exact
  rather than pessimistic; an I/O-bound pass runs to its wall budget.
- **The priority pre-scan restarted from the first root on every pass
  (`src/scanner/prescan_cursor.rs`, new).** Truncated at 0.7 s it re-examined
  the same leading directories forever. The new `PrescanCursor` remembers the
  root and depth-1 entry the last pass finished, sorts each root's entries so
  the resume point is stable, resumes strictly after it, wraps to the next root
  when one is exhausted, and is persisted to `prescan-cursor.json` beside the
  scanner index so progress survives a restart. A tree needing twenty passes to
  cover is now covered in twenty passes rather than never.
- **A pre-scan timeout aborted the whole pass, so the general walker never ran
  (`src/daemon/loop_main.rs`).** The pre-scan phase now has its own wall budget,
  `scanner.prescan_time_budget_secs` (default 60 s, `0` = no separate limit);
  exhausting it hands the pass over to the walker — which has its own
  incremental cursor and computes real recursive sizes — instead of ending it.
  Only the pass wall budget and the CPU allowance mark a pass as timed out.
- **Pressure *shortened* the scan budget (`effective_scan_budget`).** The
  Orange/Red/Critical extension was `base * 2` clamped with `.min(600)`, so with
  the shipped default of 900 s the hosts under pressure got 600 s — less than
  Green. It is now clamped to `[base, 3600]`.

### Fixed — test robustness

- `tests/integration_tests.rs` picked its fixture base with
  `Path::new("/private/tmp").is_dir()`, meant to resolve macOS's `/tmp`
  symlink. A Linux build worker can carry a root-owned `/private/tmp` left
  behind by a synced macOS path, and the two `clean` tests then failed with
  `PermissionDenied`. The new `system_temp_base()` probes for writability
  instead of existence.

### Added

- `telemetry.cpu_budget_burst_secs` (default `5.0`, clamped to `[1, 600]`,
  `SBH_TELEMETRY_CPU_BUDGET_BURST_SECS`): the depth of the CPU token bucket,
  i.e. the most CPU a single discretionary pass may spend.
- `scanner.prescan_time_budget_secs` (default `60`,
  `SBH_SCANNER_PRESCAN_TIME_BUDGET_SECS`): the priority pre-scan phase's own
  wall budget.
- **Operator-visible budget reporting.** A truncated pre-scan and a truncated
  pass now both emit an `ActivityEvent::Warning` with code `SBH-2007`
  naming which limit stopped it, how many entries it reached, the wall and CPU
  time spent, and where the next pass resumes — so a budget-starved daemon
  shows up in `sbh status` and the activity log, not only on stderr. The
  `scan complete` line now reports the pre-scan's real entry count instead of a
  hardcoded `0 entries`, and carries the pass's measured CPU.

---

## v0.6.1 **[release]**

Compare: [`v0.6.0...HEAD`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.6.0...HEAD)

### Fixed — Build artifact recognition, special location monitoring, and test isolation

- **Cargo build-profile artifact recognition (bd-8t1l):** `is_obvious_build_artifact_basename` now recognizes `debug` and `release` subdirectories when nested under an obvious build artifact directory (e.g. `target/debug`, `target/release`, `.cargo-target/debug`, `build/release`), ensuring operator-configured source trees under `/data/projects/` and `/home/*/projects/` have their build profile artifacts safely reclaimed instead of being vetoed as source code.
- **Special location filling_fast rate check:** `HorizonRule::assess` now checks write rate > 0 before computing seconds-to-exhaustion, preventing quiet small RAM mounts (< 1.8 GiB, e.g. `/dev/shm`) from falsely triggering `SpecialAlert::Critical` and premature emergency ballast releases.
- **Offline update-check test isolation:** Pinned `SBH_CONFIG` to an isolated configuration inside the temporary fixture and populated metadata cache on both XDG and macOS Application Support paths so host configs and system caches cannot interfere with offline checks.
- **systemd user-scope path isolation:** Scoped default read-write paths for `HOME` to user service scope, avoiding permission warnings.
- **Bootstrap drift repair:** Avoid emitting empty drift summary when only foreign drop-ins exist.

### Fixed — macOS installer and Homebrew tap fixes (#22, #23, #24)

- **bash 3.2 heredoc parse bug (#23, bd-fc94):** `scripts/install.sh` failed to parse under macOS stock bash 3.2.57 due to command-substituted heredocs containing single quotes (`$(cat <<'SKILL_EOF' ... Don't ...)`). Fixed by writing the inline agent skill directly to a temporary file before copying.
- **Homebrew tap formula audit (#22, bd-xt1e):** Added `depends_on :macos` to `packaging/homebrew/Formula/sbh.rb` so Homebrew's Linux syntax verification during `brew tap Dicklesworthstone/sbh` does not reject the formula for missing Linux URLs.
- **macOS unsigned/adhoc binary installation escape hatch (#24, bd-58fs):** `scripts/install.sh` now supports `--allow-unsigned` and `SBH_ALLOW_UNSIGNED_MACOS=1`, allowing users to install adhoc-signed macOS binaries with a prominent security notice while preserving strict SHA-256 checksum verification. `scripts/release-manual.sh` also warns when darwin targets are packaged without Developer ID signatures.

---

## v0.6.0 **[release]**

Compare: [`v0.5.1...HEAD`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.5.1...HEAD)

### Added — `sbh doctor --release --assets <dir|tag>`: post-publish release asset audit (bd-rc-master-ajg1.5.3)

- `src/cli/release_audit.rs` audits a release asset directory (or a tag, downloaded first with `gh release download`) the way the workflow guards itself: for every CI target the versioned archive, its `.sha256` sidecar, its `SHA256SUMS.txt` entry, the byte-identical legacy unversioned mirror with its sidecar, and the architecture of the `sbh` inside the tarball (ELF `e_machine` / Mach-O `cputype` against the labelled triple, the v0.4.23 incident shape); plus `release-provenance.json` with non-empty `tag`, `sha`, `run_id`, `timestamp`, `rustc_version` and the right tag. macOS codesign/notarization is reported as a warning, not checked. Exit 1 on any failure; `--json` carries the findings. Fixture tests build a workflow-shaped set with real `tar -cJf` archives and fail it four ways (mislabeled tarball, wrong sidecar, missing mirror, provenance tag mismatch). The release doctor's drift check reuses `release_audit::ci_target_host`.
- The Release workflow gains a `asset-audit` job after publish: it extracts the just-built Linux x86_64 `sbh`, runs `sbh --json doctor --release --assets <tag>` against the published release, uploads the JSON, and the Homebrew tap update now depends on it. docs/macos.md's manual fallback tells operators to run the same audit before uploading.

### Added — real-pressure scenario: a loop-mounted ext4 written to ENOSPC (bd-rc-master-ajg1.11.3)

- `tests/daemon_e2e.rs` gains `zero_free_volume_releases_the_pool_and_keeps_writing_state` (sudo-gated like the other loop-mount scenarios, run with `--ignored`): a 512 MiB ext4 image with a provisioned four-file 16 MiB pool and a stale Definite target is written until the filesystem refuses (`ENOSPC`), repeatedly, because the daemon releases ballast while the fill is still running. The daemon, on real statvfs and without injection, must record Orange→Critical, release all four files, delete the stale target, keep rewriting `state.json` (on the root filesystem) through the incident, and leave the filler untouched. On this host: 491 MB to ENOSPC over two fills, the whole incident in 96 s. The CI `daemon-e2e` job's loop-mount step already runs the ignored scenarios on ubuntu.

### Added — `sbh doctor --release` drift checks (bd-rc-master-ajg1.5.6)

- Four checks join the release doctor, all through GitHub CLI: `release.latest_assets` (the latest release's asset list satisfies the updater contract for every CI target and carries `release-provenance.json`; missing names are listed per target), `release.tap_version` (the tap's `Formula/sbh.rb` version equals the latest tag), `release.workflows_enabled` (`ci.yml`, `release.yml`, `cert-expiration.yml` are registered and active), `release.cert_expiration_run` (the last cert-expiration run concluded successfully). Without GitHub access they warn instead of failing, so `doctor --release` stays usable offline. Fixture tests cover a complete v0.5.1 asset set, a release missing one target and the provenance document, a lagging formula, a disabled workflow, a failed run, and the offline case.

### Changed — `crates/sbh_mach` is a workspace member and its tests run in the macOS lanes (bd-rc-master-ajg1.1.4)

- The root manifest declares `[workspace] members = [".", "crates/sbh_mach"]`, so `cargo metadata` sees the FFI crate and the `macos-platform` CI job runs `cargo test -p sbh_mach` on both the arm64 and the Intel runner; its eight tests (including the `HOST_VM_INFO64` count regression) had never executed in CI. The root crate still forbids unsafe code; the manifest and AGENTS.md say why the Mach crate cannot.

### Added — claims registry: numbers in README prose are checked against the code (bd-rc-master-ajg1.12.4)

- Prose can carry `<!-- claim:<id> -->value<!-- /claim -->` markers; `sbh docs --check` verifies each value against the generated document (ids `constants.<area>.<name>[.raw]`, `pressure.<level>.<column>`, `scoring.<factor>`, `exit.<code>`) and `sbh docs --render` rewrites only the value between the markers. Findings name the claim, its line, the expected and the found value; unknown ids fail. 49 numbers in README "How It Works" carry claims now (controller gains, thresholds, breaker, channel bounds, logger rotation, guardrail bounds, scoring losses and weights, regret rates, ballast layout, RSS limits, VOI budget, inotify budget, control-socket limits).
- Corrections the claims exposed: the e-process upper bound is 3.5 (prose said 5.0); the circuit breaker trips after 5 failures (prose said 3); the walker's work queue is unbounded and its result channel holds 10000 entries (prose said a 4096-entry work queue); ballast provisioning stops at the provisioning floor `max(orange, red + 2)` = 10% with the defaults (prose said 20%); the daemon warns at 256 MiB of RSS and exits at 500 MiB while the systemd unit caps the cgroup at `MemoryMax=256M` (prose said one 256 MB hard limit).
- Coverage guard: the bin test `readme_how_it_works_unmarked_numbers_do_not_grow` lists every bare number in "How It Works" prose that no claim, generated region, table, code block, backtick span, link or comment covers and fails when the count exceeds a budget (103 after this pass). New constants: `logger::dual::SQLITE_FAILURE_TRIP`, `daemon::service::SYSTEMD_MEMORY_MAX`; the constants table gains the JSONL rotation, control-socket, VOI and inotify-budget rows (129 rows).

### Added — README v0.6.0 sections generated from the code: behavior matrix, exit codes, state.json fields (bd-rc-master-ajg1.12.5)

- `sbh docs` sections `behavior-matrix` (both presets, `v0.6` default and `v0.5`, from `daemon::policy::BehaviorPreset::base_cells`: 3 memory rows × 5 disk columns, cell = scan / cleanup / ballast / notify), `exit-codes` (the C-EXIT contract, `cli::docs::EXIT_CODES`, checked by the bin test against `CliError::exit_code` and the help epilog) and `state-fields` (every top-level `state.json` field with its JSON type from a default `DaemonState` and a meaning; the test fails when a field is added without a row). README gains "Behavior Matrix" under the policy engine, "Exit Codes" before "Error Codes" and "state.json Fields (schema 2)" under the state file protocol; AGENTS.md gains "Exit Codes". The `label()` accessors of the behavior enums and `BehaviorPreset::base_cells` are public.

### Added — doc-contract tests: documented flags and file references must exist (bd-rc-master-ajg1.12.3)

- The bin test `documented_commands_flags_and_file_references_resolve` checks the README "Command Reference" and the AGENTS.md "CLI Command Reference" against clap: every `sbh …` row names a real command and every `--flag` in the row exists on that command, an ancestor, or the global flags (a flag may sit between path words, `sbh service --systemd reinstall-unit`); every backticked `src/`, `docs/`, `scripts/`, `tests/`, `.github/` path in README, AGENTS.md, CHANGELOG and docs/*.md exists. Findings name the file, the row and the flag or path. `cli::docs::{undocumented_flags, missing_file_references}` carry fixture tests including the negative case (a typo'd flag is reported). It found `--purge-dropins` documented on the wrong command (resolver fixed) and a naming example in docs/testing-and-logging.md pointing at a file that never existed (corrected).
- `scripts/ci_docs_update_check.sh` also runs `quality-gate.sh --check-stages` in its drift phase.

### Changed — the pressure, scoring, error-code and constants tables are generated from the code (bd-rc-master-ajg1.12.2)

- `sbh docs` gains the sections `constants` (117 named defaults and limits: pressure thresholds, controller gains, prediction, EWMA, guardrails, deletion breaker, scanner and walker budgets, scoring and risk budgets, ballast, quarantine, daemon channels and self-monitor, logger), `pressure-levels` (the default thresholds crossed with the controller's response table), `scoring-weights` and `error-codes`; `sbh docs --json` carries them. The README pressure and error-code tables and the AGENTS.md pressure, scoring, error-code tables plus a new Runtime Constants section are rendered regions; `sbh docs --check README.md AGENTS.md` runs in the bin tests, `scripts/ci_docs_update_check.sh`, the quality-gate `docs-drift` stage and CI.
- The controller's per-level response is a named table (`monitor::pid::RESPONSE_TABLE`) instead of literals in `response_policy`; a test pins the previous behavior at eleven points. Other literals became named constants at their point of use: the guardrail e-process clamp (`E_PROCESS_LOG_MIN/MAX`), the walker's result channel bound and channel timeouts.
- Corrections the generator exposed: AGENTS.md listed a 35/20/10/5 threshold generation (the code is 20/14/10/6 with Critical below Red) and a 3-failure circuit breaker (the default is 5); the README said Critical starts at half the Red threshold (the code treats anything below `red_min_free_pct` as Critical). `src/core/errors.rs` now has an `ERROR_CODES` catalog checked against every variant.
- docs/adr-tui-integration-strategy.md records what shipped (ftui git dependencies pinned at `v0.6.0` behind the default `tui` feature) as an amendment to the original "no FrankentUI crate" decision.

### Added — incident replay: `sbh dashboard --replay <activity.jsonl>` (bd-rc-master-ajg1.4.13)

- The cockpit can be driven from a captured activity log instead of a daemon: every screen shows the log's events up to a moving cursor, the Overview shows a state reconstructed from them (counters, per-mount pressure, ballast counts, last scan), and the header carries `REPLAY <file> t=<ts> i/n <speed>`. `--speed 1x|10x|max` sets how fast log time runs, `--from <RFC 3339>` starts later; `Space` pauses/resumes, `,`/`.` step one event, `Home`/`End` seek (the keys the bead named, `[`/`]`, stay screen navigation). Lines that do not parse are skipped and counted; ballast actions are refused with a hint. No daemon, socket, or database is touched.

### Added — Diagnostics thread health and a live VOI overlay (bd-rc-master-ajg1.4.11)

- The Diagnostics screen's Runtime pane lists the daemon's four threads from `state.json` (`running`/`stalled`/`dead` with the heartbeat age), or says the daemon did not report thread health.
- `state.json` carries a `voi` block (enabled, budget and its use by the last plan, exploration split, fallback state, calibration windows and recent MAPE, paths tracked, when the last maintenance plan was made and its top paths). The VOI overlay (`v`) renders it instead of the literal "5 paths/cycle, 80/20" it used to print, flags a stale state file, and explains when a daemon predates the block or no state is loaded.

### Added — the dashboard's Log Search screen searches (bd-rc-master-ajg1.4.10)

- Screen 6 was a read-only mirror of the Timeline with a `<not-yet-editable>` query line. It now has one: `/` edits the query inline (Enter runs it, Esc cancels, and the editor owns every key meanwhile), `n`/`p` page through results, `c` clears, `Enter` opens the selected entry on the Timeline. The grammar is free words (every word must appear in the entry's path, event type, severity, message, error code, pressure level or details, case-insensitively) plus `type:<event>`, `level:<info|warning|critical>` (a minimum), `path:<prefix>`, `id:<decision-id>` and `since:<15m|1h|24h|7d>`; the header shows the active filters, the page, and the backend that answered.
- Data: the telemetry adapters gained `search_events`. SQLite answers with `WHERE` clauses (`LIKE` with escaped wildcards for words and the path prefix, `timestamp >=` for `since:`) and `LIMIT/OFFSET` paging; JSONL filters a bounded tail in memory; the composite prefers SQLite and falls back to JSONL, and says which one answered.

### Changed — test counts in the docs are generated (bd-rc-master-ajg1.1.5)

- `scripts/test-census.sh` counts every cargo test target with `cargo test <target> -- --list` (library with the default features and with the lean set, the binary, every integration file) plus the e2e shell cases the suite defines, and prints a Markdown table; `docs/testing-and-logging.md` embeds it between `sbh-census` markers, `--check` fails on drift, `--write` rewrites it, `--self-test` checks the counting. The hand-typed summary it replaces was stale by 35–270 % per row. The quality gate runs `--check` as the SOFT `test-census` stage.
- `scripts/quality-gate.sh --write-stages` rewrites the stage table embedded in `docs/quality-gate-runbook.md` and `docs/testing-and-logging.md` (the "N stages: H HARD, S SOFT." line included), `--check-stages` fails on drift, and the SOFT `stage-docs` stage runs that check; with `docs-drift` and `test-census` the gate has 30 stages (21 HARD, 9 SOFT).

### Added — `sbh docs`: README tables generated from the code (bd-rc-master-ajg1.12.2, first slice)

- `sbh docs` prints a versioned JSON document built from the binary's own tables: every `SBH_*` environment variable (a registry a test keeps equal to the names the code reads, each config override naming its `config.toml` key), every command and flag from clap, the dashboard's screens, keymap, palette actions and playbook, and the default configuration as TOML. `--section <name>` prints one section's Markdown.
- `sbh docs --render <file>` rewrites the regions a file marks with `<!-- sbh-docs:begin <section> -->` … `<!-- sbh-docs:end -->`; `--check <file>` exits 1 naming the drifted regions. README's environment-variable table, dashboard keybinding tables, palette list and triage playbook are such regions now; `scripts/ci_docs_update_check.sh` runs the check and the quality gate has a `docs-drift` stage.
- Contract tests: the keymap resolves every global and overlay binding in its context and no global key shadows a documented screen key; every `sbh <command>` in README's Command Reference exists in clap; README's generated regions match the build.

### Changed — the quality gate cannot pass vacuously (bd-rc-master-ajg1.1.3)

- `scripts/quality-gate.sh` counts the tests each stage executed (the sum of its `test result:` lines; the e2e suite's `summary pass=N fail=M` line) and records a test stage that exits 0 having selected no test as `vacuous`, a failure of that gate; `summary.json` carries `executed_tests` per stage and in total, and the console shows the count next to each PASS.
- The stages are one table in the script; `--print-stages [--markdown]` prints it and `docs/quality-gate-runbook.md` and `docs/testing-and-logging.md` embed the Markdown output between `sbh-qg:stages` markers. `--self-test` checks the accounting and the vacuous path against fixtures without cargo.
- The TUI and fallback stages pass `--features tui` explicitly (it is a default feature since 4.7, so the nine TUI stages and `fallback` that used to select zero tests now execute 900+ and 42). New stages: `cli-exit-codes`, `decision-e2e` (split from `decision-plane`), `explain-ledger`, `dashboard-pty`, and `daemon-e2e` (SOFT: its idle-CPU case is load-sensitive). 27 stages: 21 HARD, 6 SOFT.

### Added — dashboard ballast actions execute (bd-rc-master-ajg1.4.15)

- On the Ballast screen `Shift-X` releases every available file on the selected volume and `p` replenishes it, each behind the confirmation modal; `x` stays the global one-file quick-release. Enter performs the action: through the running daemon's control socket (scoped to the selected mount), or directly on the pool when no daemon holds it, the way `sbh ballast release`/`replenish` do; a daemon without a control socket is a refusal, not a race. The outcome (files released or recreated, bytes, a free-space floor holding files back, an already-full pool) or the daemon's refusal is the notification, and the dashboard refetches state.
- Operator-driven releases and replenishes through the control socket are now logged like the daemon's own (`ballast_release` with `pressure = "control"`, `ballast_replenish`), so they appear on the Timeline and in `sbh stats`, and the release controller is told so an operator's release is not refilled at once.
- `state.json` carries `ballast_pools`, one record per mount (mount, pool directory, filesystem, strategy, available/total files, releasable bytes, skipped and why), sorted by mount. The Ballast screen lists those instead of a single volume synthesized on whichever monitored mount came first, so a release is scoped to a mount that has a pool; quick-release lands on a volume with files to give. A state file from an older daemon still parses (the list is empty and the aggregate volume is synthesized as before).
- `tests/dashboard_pty.rs` drives the shipped binary under a pseudo-terminal against a sandbox daemon: screens 1–7 draw their headers, `x` then Enter releases one ballast file (the daemon's event and pool count prove it), and `q` exits cleanly.

### Changed — the cockpit ships in the default build (bd-rc-master-ajg1.4.7)

- `tui` is a default feature: `cargo install`, the release workflow, and CI all build the same feature set (`cli,daemon,sqlite,tui`), so `sbh dashboard` is the frankentui cockpit on every shipped binary. A lean build still exists with `--no-default-features --features cli,daemon,sqlite`.
- The pre-cockpit crossterm dashboard (`src/cli/dashboard.rs`) moved behind the off-by-default `legacy-crossterm-dashboard` feature; `sbh dashboard --legacy-dashboard` remains the plain live status view.
- `sbh dashboard --start-screen <overview|timeline|explainability|candidates|ballast|log_search|diagnostics|remember>` opens the cockpit on that screen for the session without touching the saved preference; an unknown name is a usage error listing the choices.
- `REDUCE_MOTION` (any value but `0`/`false`/`no`/`off`) selects reduced motion the same way `NO_COLOR` disables color; the README's preferences path is the real `~/.config/sbh/preferences.json`.
- Enter on the ballast release confirmation (quick-release `x`, or the Ballast screen's release keys) now performs the release through the daemon's control socket, scoped to the selected mount (one file, or every available file for release-all), and refetches state; the result, or the daemon's refusal, is the notification.
- Without an interactive terminal the cockpit route degrades to the live status view with one stderr line; an explicit `--new-dashboard`/`--start-screen` on a pipe is refused with a "stdout is not a TTY" error. The e2e dashboard cases run the cockpit under a PTY (`script`) and quit it with `q`.

### Added — build metadata in every build path (bd-rc-master-ajg1.5.4)

- A `build.rs` records the git sha (with `-dirty` when the tree has uncommitted changes, or the packager's `SBH_BUILD_GIT_SHA` outside a checkout), the target triple, the profile and a reproducible RFC 3339 timestamp (`SOURCE_DATE_EPOCH`, else the commit time, else the build time). `sbh version --verbose` and the `sbh_info` metrics line read them; a build with none of the sources still says `unknown` instead of failing.

### Changed — the dashboard reads the decision ledger (bd-rc-master-ajg1.3.3)

- The TUI's SQLite telemetry adapter reads `decision_log` for the Explainability screen (real decision ids, factors, veto reasons, policy mode, and the full record for the detail pane) instead of projecting `artifact_delete` rows; a database without the ledger, or with an empty one, falls back to the activity-log projection and is marked partial with the reason. Timeline `artifact_delete` rows carry the id of the decision that approved them (joined from the ledger for SQLite rows, from the line for JSONL) and `Enter` on such a row opens that decision on the Explainability screen. The `tui` feature also compiles again: its `LogEntry` fixtures had missed the `quarantined` field.

### Added — the daemon's own files against the volumes it reclaims (bd-rc-master-ajg1.7.4)

- At startup the daemon checks whether the activity database, the JSONL log and `state.json` share a mount with a scan root, a special location or a ballast pool. It logs one `logging.on_monitored_fs=... device=... paths=[...]` line, carries the result in `state.json` under `logging`, and `sbh status` warns; `sbh doctor --system` gains `logging.on_monitored_fs` (WARN, FAIL while that mount is at Orange or worse). While the mount is pressured, every JSONL line is mirrored to the RAM fallback (capped like the fallback) and the daemon says so once per level change.
- `state.json` is padded to a fixed 64 KiB; when the atomic temp-file write cannot allocate on a full volume, the file is rewritten in place, so status keeps updating exactly when the disk is full.

### Changed — one logging degradation chain (bd-rc-master-ajg1.7.2)

- The daemon's JSONL settings are now a single definition (`JsonlConfig::for_daemon`): rotation at 50 MiB keeping 5 files, fsync every 30 seconds, and the RAM-backed fallback enabled (`/dev/shm/sbh-<uid>.jsonl` on Linux, `$TMPDIR/sbh.jsonl` elsewhere), never rotated and truncated at 16 MiB. An idle timer in the logger thread fsyncs lines written before a quiet spell once the interval passes. SQLite trips after 3 consecutive write failures and is retried every 50 events, which is what the code always did; the README said 50 failures. At open, a database whose `auto_vacuum` is not FULL is converted only when it is larger than 64 MiB.

### Added — reserve sizing from observed write bursts (bd-rc-master-ajg1.2.18)

- The daemon measures, per mount, the peak used-bytes growth inside each reaction window (an EWMA of poll + scan + reclaim latency, five-minute prior) and keeps the samples in a t-digest persisted as `burst_stats.bin` beside `state.json`. The reserve target is the 0.99 quantile of those windows: the digest's own quantile after 50 windows, a generalized Pareto tail fit above the 0.9 quantile from 10 windows, and never below two ballast files. `state.json` carries it per mount as `reserve_state.burst` (`recommended_bytes`, `q99_bytes`, `windows`, `reaction_window_secs`, `method`, `horizon_minutes` at the burst rate); `metrics.prom` exports `sbh_reserve_recommended_bytes` and `sbh_burst_q99_bytes`.
- `sbh tune` recommends `file_count = ceil(reserve / file_size)` per pool (`ballast.file_count` for a single un-overridden pool, `ballast.overrides.<mount>.file_count` otherwise) and `sbh doctor --system` gains `ballast.reserve_coverage`, which FAILs when a pool's releasable bytes fall short of that reserve. `sbh status` shows the required bytes, the estimate method and the window count in the reserve column.

### Changed — event-scoped Green passes (bd-rc-master-ajg1.8.8)

- A filesystem event no longer dirties the whole configured root: it resolves to the project directory below the root that contains the change (the root itself when the change is at the root, when that directory is an artifact tree, or when more than 64 projects are dirty at once). The scanner polls the event source every 2 seconds while idle and runs the scoped pass itself at Green or Yellow, reported as `reason=event` in `scan_complete` and paced by the base `min_rescan_interval_secs` only. Before, Green passes only happened on the maintenance interval and walked everything.

### Changed — inotify watch budget allocation (bd-rc-master-ajg1.8.4)

- The scanner's recursive inotify plan always watches every root and depth-1 directory and spends the rest of `scanner.event_watch_budget` on the most active directories (per-directory event-rate EWMA, directory-mtime prior for never-watched subtrees). Directories left unwatched under a watched parent are reconciled as their own scan paths instead of dirtying the whole root, and an incomplete plan is re-allocated every 15 minutes from observed rates without losing events.
- inotify queue overflows reconcile everything once and then back off (30 s, doubling per consecutive overflow, capped at 30 min); overflows inside the window are coalesced into one deferred reconciliation. `scan_complete` details gained `event_overflows` and `event_watch_replans`; the `scanner_events:` log lines gained `frontier_dirs`, `overflows`, `backoff_secs` and `replans`.

### Added — daemon control socket

- The daemon serves `control.sock` beside `state.json` (mode 0600, per-boot token in `daemon.lock`, JSON line in / JSON line out). `sbh daemon ping|scan-now|reload|shutdown` and `sbh policy status|promote|demote` talk to it; `sbh status --json` asks a running daemon to rewrite `state.json` first and reports `"source": "socket"`. Promotions persist `[policy] initial_mode` after a config backup. `[core] control_socket_enabled = false` turns the socket off.

### Added — Prometheus textfile export

- The daemon writes `metrics.prom` beside `state.json` with every state write (atomic, world-readable) for node_exporter's textfile collector: daemon identity/uptime/CPU/RSS/budget, per-mount free ratio, pressure level, fill rate, forecast, reclaim capability, controller state and ballast bytes, plus scan/deletion/byte counters, policy mode and thread liveness. `sbh metrics` prints it; `[telemetry] metrics_enabled = false` turns it off and removes a stale file.

### Fixed — daemon scanner hot loops at Orange (bd-8aeq)

- A definite cargo `target/` replayed from the scanner index was re-classified from the root directory's own entries and downgraded to `unclear`, so the Orange cell held it back forever while the replay re-dispatched it twice a second. Index records now persist the walk's structural signals (checkpoint version 2; an old index is walked once more) and replays score with them.
- The scanner applies the behavior cell's certainty gate itself: held-back candidates are neither dispatched nor counted toward the pressure byte target, and a pass whose dispatches reclaimed nothing (dry-run, observe mode, dampened or failed batches) is paced like an empty pass. Measured on the operator workstation at injected Orange: 575 passes / 92.8 CPU-s per five minutes before, 4 passes / 8.6 CPU-s after.

### Changed — status and check JSON schema 2

- `status --json` and `check --json` carry `"schema_version": 2`; each mount's `platform` block is keyed by filesystem family (`darwin.apfs` on APFS, `linux { fs_type, is_ram_backed, is_readonly, device_id }` on Linux, `{}` elsewhere) and the APFS-only mount keys, including `free_excludes_purgeable`, appear only on APFS.

### Added — diagnostics and recovery

- `sbh doctor --service [--user]` diffs the installed systemd unit or launchd plist against the generator (hardening directives, `Type=`, binary, drop-ins, condition gates); `sbh service --systemd reinstall-unit [--purge-dropins]` rewrites the unit with a backup beside it.
- `sbh explain --why-not DIR [--counterfactual]` scores a directory now and names the first rail that stops it; `sbh explain --replay ID` re-scores a recorded decision with the current code.
- `sbh emergency --min-age MINUTES` (default 5) is emergency mode's only age floor; emergency prints a decision id per candidate.

---

## v0.5.1 **[release]**

### Fixed — rch target dirs are reclaimed on idle time, not birth time (regression from v0.5.0)

v0.5.0 widened reclaim to key on `CACHEDIR.TAG` rather than directory name.
Cargo writes `CACHEDIR.TAG` into every target dir, so rch's remote
`CARGO_TARGET_DIR` trees — previously invisible to the name matcher — became
first-class candidates. Being the largest directories on a build host, they
scored highest.

They were also removed **while builds were writing to them**, because
`EntryMetadata::effective_age_timestamp` ages directories by *birth* time. That
is deliberate and correct for ordinary caches (a directory's `mtime` bumps on
every child add/remove, so an active `target/` looks perpetually young), but it
inverts for an rch pool dir: a warm cache created days ago and rebuilt into ever
since still reports an age of days, so it scores as maximally abandoned exactly
when it is busiest. On one host this removed an 18.9 GB and a 12.3 GB pool dir
in a single sweep.

Removing a pool dir does not reclaim reusable space. It forces every subsequent
dispatch sharing those build dimensions to rebuild the whole crate graph from
cold.

Reclaim of rch-managed dirs now mirrors rch's own contract
(`rch-common/src/stale_target_reap.rs`):

- scope is exactly rch's `REAP_GLOBS` — the `-job-`, `-pid-` and `-pool-`
  marker shapes under `.rch-target-`. Bare `rch_target_*` and `target` trees
  keep their existing scoring.
- eligibility is **recursive tree idleness**, tested with an early exit on the
  first fresh file, not the directory's own timestamp.
- idle floors match rch: 12 h for per-job and per-pid dirs, 168 h (7 days) for
  pooled ones, which rch treats as warm caches rather than short-TTL targets.
- an indeterminate result (unreadable subtree, or a tree past the traversal
  guard) vetoes rather than removes, deferring to rch's own reaper.

Vetoed candidates are never plannable in any mode, including emergency
escalation.

### Fixed — `sbh stats` no longer looks broken when the daemon runs as root

The activity database lives under the invoking user's data dir. With the usual
root-owned daemon, an unprivileged `sbh stats` correctly found nothing and
reported a bare `no_database`, which reads as a malfunction. It now detects the
root-owned database and points at `sudo sbh stats` (JSON output gains `hint` and
`root_db_path`).

---

## v0.5.0 **[release]**

### Changed — build-cache reclaim is now keyed on `CACHEDIR.TAG`, not directory name (bd-k0t3r)

**This widens what the reclaim daemon will delete. Read before rolling out.**

Previously a regenerable build cache was recognised only by directory *name*
(`rch_target_*` plus a fixed set of `target`-like patterns) together with
structural markers (`deps/`, `incremental/`, `.fingerprint`) that live one level
down under `debug/` and `release/`. Cargo target dirs under arbitrary names —
`srw`, `p4-verify`, `*bld`, the shared `cargo-target` — matched no name pattern
and exposed no markers at their own root, so they were never reclaimed. They
were also the largest consumers, and drove `/` to ~98%, at which point the host
starts killing in-flight builds.

Reclaim now detects cargo's canonical `CACHEDIR.TAG` marker, **with signature
validation**, so a file merely *named* `CACHEDIR.TAG` cannot mark a directory
reclaimable.

Operationally: directories that were previously invisible to the sweeper are now
eligible. That includes isolated `RCH_TARGET_BASE` target dirs. Verify on a
canary host before fleet rollout.

### Fixed

- Scanner duty cycle is bounded so a productive pass cannot pin a core.
- Scanner/walker error mapping, symlink handling, and diagnostics refined.
- Five exhaustive struct literals that `cargo test --lib` never compiled.
- `clippy -D warnings` clean, including the two deletion fail-safes, which keep
  their deliberate negative-first form (`if !complete { skip } else { delete }`)
  under an annotated `#[allow(clippy::if_not_else)]` rather than being inverted.

### Notes

- Lib tests: 1404 passed, 0 failed. Run them as a **non-root** user — as root,
  `fallback_when_primary_dir_unwritable` cannot exercise its fallback because
  root can create the "unwritable" path, producing ~20 environmental failures
  that are not defects (see #19).

## v0.4.40 **[release]**

Tag: [`v0.4.40`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.40) | Compare: [`v0.4.39...v0.4.40`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.39...v0.4.40) | 2026-08-16

### Fixed — interactive clean/emergency deletions use the full preflight veto stack

- Adversarial review of the v0.4.39 emergency escalation found that the interactive `clean` and `emergency` paths (no `--yes`) removed accepted candidates through a bare `remove_dir_all`, bypassing the source-tree floor, active-lease, open-file, and marker vetoes the `--yes` batch path enforces. Both now go through the same preflight stack ([`0dde89a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0dde89ae3356570d5e08bd08057c362f784a7373)).

## v0.4.39 **[release]**

Tag: [`v0.4.39`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.39) | Compare: [`v0.4.38...v0.4.39`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.38...v0.4.39) | 2026-08-15

### Added — process-scoped active-target leases

- A live cargo/build target is neither marker-protected nor an open file, so it could be reclaimed mid-build. A build can now hold a process-scoped lease on its target that survives `exec`; leases are probed on canonical paths so symlink ancestors cannot fail open, and a watchdog keyed on the process group releases them when the process dies ([`8ed845b`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/8ed845b4daa24e8d75b8ee682cfb0e9151ff28f0), [`37111db`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/37111dba9bd2c38d1286f33b2fbfaf27d8d88e85), [`430b7dd`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/430b7dd4ef6552d7407a4f591d8ff30855324368), [`fd9298f`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/fd9298f2cac6d92888ddc430db6e54dbb129f6f1)).

### Changed — emergency mode acts on `Review` candidates

- `sbh emergency` only admitted `Delete` decisions, so a corpus that scored entirely as `Review` made the last line of defence a no-op on a full disk. Review candidates are now eligible in emergency mode, with every hard safety rail unchanged ([`1923bc8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/1923bc898da3b9b0afe000dc7fac2f372b097f8b)).

### Fixed — every skip is attributed

- A run reporting 221 candidates, 221 skipped, and 0 bytes freed with no reason was indistinguishable from a malfunction. `clean` and `emergency` reports now attribute each skip (`skipped_by_reason`) and flag a stalled run, on the no-candidates path too ([`8e10858`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/8e10858b5ca794a489e255b22a95103fcb0539f5), [`b00ca43`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/b00ca43bac83b6f6779f5fc128ae1a878b83df6b), [`c47ce06`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/c47ce06289281da1957b22ec6b5882accf7a1789)).
- Local builds use the parallel rustc front-end (`-Z threads=4`) ([`94fa77a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/94fa77a85355b50f0092c899be6e02a91966a994)).

## v0.4.38 **[release]**

Tag: [`v0.4.38`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.38) | Compare: [`v0.4.37...v0.4.38`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.37...v0.4.38) | 2026-08-11

### Performance — protected sacred verdicts are memoized across daemon passes

- Re-proving sacred overlaps every pass recursively walked known-protected `/data/tmp` candidates and pegged a core. Only *protected* verdicts are cached (never "clean", which would fail open if a marker appeared later): TTL 600 s, capacity 4096, invalidated when the root's mtime changes ([`12fd99e`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/12fd99e355cb6aea3f874a399ca4a3a15843a870)).

## v0.4.37 **[release]**

### Fixed — sparse files are sized by allocated blocks (#17)

The walker sized every entry with `meta.len()` (`st_size`, the *apparent*
logical length) in `entry_metadata`, and accumulated directory content size the
same way via `child_meta.len()`. A sparse file therefore contributed its full
logical size rather than the space it actually occupies: a 20 GiB `set_len`
image with zero allocated blocks was reported as 21474836481 bytes, and a
real-world store directory holding one sparse disk image reported 927 GiB of
usage that did not exist on the device.

Entries are now sized by allocated blocks (`st_blocks * 512`) on Unix, which is
what a ballast/reclaim tool has to reason about — reclaiming a sparse file
returns only its allocated extents, not its logical length. Apparent length is
still available where the logical size is the meaningful quantity.

### Also in this release

- Ballast health reporting: `Unconfigured` now outranks `Indeterminate`, an
  unreadable reserve is never reported as empty, and the unreadable tally is
  surfaced instead of being silently folded into the healthy count.

---

## v0.4.36 **[release]**

Tag: [`v0.4.36`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.36) | Compare: [`v0.4.35...v0.4.36`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.35...v0.4.36) | 2026-08-02

### Performance — ancestor canonicalization is memoized

- `resolve_absolute_path` called `canonicalize` once per path, one `readlink` per component, re-resolving the same ancestor chain for every descendant. Ancestors are now memoized, which ends the scanner's readlink storm on wide trees ([`74e52a9`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/74e52a95b32c2daae49ba4ab4b8bd3b9f4c4a991)).

### Fixed — macOS zombie processes

- `command_output_with_timeout` dropped a timed-out child before reaping it, leaking one zombie per timed-out command for the life of the process ([`3508685`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/35086853bc69b87250d2fcdf25c2b37abd7068be)).

## v0.4.33 **[release]**

Tag: [`v0.4.33`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.33) | Compare: [`v0.4.32...v0.4.33`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.32...v0.4.33) | 2026-07-02

### Added — safe `/root` build-artifact backstop

- A stale 241 GB `/root/cass-ft-target` filled a worker because `/root` is a hard system-path veto and the artifact-basename rule had no `*-target`/`*_target` suffix. A narrow, safety-gated backstop now reclaims regenerable build targets under `/root` ([`1389645`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/13896455a4c3c8ef7a29e6cd6240f32234325da0)).
- `Cargo.lock` completed with ftui's transitive `fsqlite-*` dependencies so `--locked` source builds resolve ([`7298046`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/7298046e627d1cc4f07f23b0a663a173782df1c2)).

## v0.4.32 **[release]**

Tag: [`v0.4.32`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.32) | Compare: [`v0.4.30...v0.4.32`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.30...v0.4.32) | 2026-06-30. The v0.4.31 version bump below was never tagged; this release carries it.

### Added — Go caches are reclaimable; scanner v2 is the default engine

- `GOCACHE`/`GOMODCACHE` trees (tens of GB under arbitrary names; module dirs ship a `go.mod` and are mode `0555`) are now recognized, pass the source-code veto, and can be removed. The v2 scanner engine is the default ([`7e50e27`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/7e50e2787b077d1a2447a27b3818d8ee2559105c)).

### Fixed

- The daemon's multi-volume ballast coordinator ignored `[paths] ballast_dir` and always used `<mount>/.sbh/ballast` ([`0e8f703`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0e8f703b42deb6b50ec6ed70091296f5dba6a08c)).
- `ftui` is sourced from git instead of a local `/dp` path so `cargo install --git` works off the build host (#12) ([`0f534d8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0f534d8c9c4a20e90eb626b946e74a9bda0248b9)); the empty-pass no-progress fix landed via #13 ([`8591776`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/8591776757b425f24dcd03dfbb71f62c505527cd)).

## v0.4.31

Never tagged; shipped in v0.4.32 above.

### Added — kernel writeback (dirty-page) tuning

sbh already runs its daemon at `Nice=19` + `IOSchedulingClass=idle`, but the worst
interactive-latency stalls on busy build hosts come from *kernel* writeback behavior that no
per-process nice/ionice can fix. On a high-RAM box the default percentage-based
`vm.dirty_ratio`/`vm.dirty_background_ratio` knobs let many GB of dirty pages accumulate before
writeback throttles (e.g. ~24 GB at `dirty_ratio=10` on a 247 GB host); they then flush in bursts
through kernel writeback threads (`btrfs-endio-write` and friends) that ignore the producing
process's ionice class, so the interactive terminal stalls behind each multi-GB flush. The fix is
to replace the ratio knobs with absolute byte limits (`vm.dirty_bytes`/`vm.dirty_background_bytes`)
sized for continuous, gentle writeback.

sbh now models this cross-platform and applies it on Linux:

- **`sbh tune`** gained a `KernelWriteback` recommendation category. It sizes the byte limits from
  the backing device's **measured write bandwidth** (a short, bounded, non-destructive on-volume
  micro-benchmark with random data; `--no-benchmark` falls back to an NVMe/SSD/HDD device-class
  heuristic). At a typical ~512 MiB/s SSD with the default 1 s background-drain target and 4:1 hard
  ratio this lands on `vm.dirty_background_bytes=512 MiB` / `vm.dirty_bytes=2 GiB`. `--apply`
  (root) writes the live `/proc/sys/vm` knobs **and** persists a backup-first, self-documenting
  `/etc/sysctl.d/99-sbh-writeback.conf`, validates it with `sysctl -p`, and warns about any
  later-loading `sysctl.d` file that would override the byte limits with a ratio.
- **`sbh tune --revert-writeback`** (root) restores the most recent backup of the sbh snippet (or
  removes it) and reloads sysctl.
- **`sbh doctor --system`** adds a `system.writeback_tuning` check that WARNs when the RAM-derived
  dirty pool exceeds `system_tuning.writeback_pool_warn_bytes` (default 4 GiB), escalated for
  copy-on-write filesystems (btrfs/zfs). It is read-only (heuristic only, never benchmarks) and
  returns PASS/not-applicable on platforms without tunable writeback limits (macOS).
- **`sbh install`** applies + persists the tuning automatically when run as root
  (`system_tuning.writeback_auto_apply_on_install`, default on); non-root installs print the
  `sudo sbh tune --apply --yes` hint.

This is **never applied by the daemon at runtime** — the hardened system-scope unit sets
`ProtectKernelTunables=true` (so the daemon cannot write `/proc/sys`), and silently mutating global
kernel state from a background daemon would violate sbh's explainability/least-surprise principles.
All mutation is operator-invoked, root-gated, backup-first, and reversible.

New `[system_tuning]` config section (with `SBH_SYSTEM_TUNING_WRITEBACK_*` env overrides):
`writeback_enabled`, `writeback_auto_apply_on_install`, `writeback_target_drain_secs`,
`writeback_hard_ratio`, `writeback_min_background_bytes`, `writeback_max_background_bytes`,
`writeback_benchmark_enabled`, `writeback_benchmark_bytes`, `writeback_pool_warn_bytes`,
`writeback_sysctl_path`.

New PAL surface: `writeback_state()`, `block_device_for()`, `apply_writeback_runtime()`
(Linux reads `/proc/sys/vm` + `/sys/block`; other platforms return not-applicable). New
platform-agnostic `tuning` module (`tuning::writeback`, `tuning::bandwidth`) holds the sizing,
assessment, `sysctl.d` rendering, conflict detection, and bandwidth estimation, fully unit-tested.

---

## v0.4.30 **[release]**

Compare: [`v0.4.29...v0.4.30`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.29...v0.4.30)

### Fixed — empty-pass cooldown now keys on reclaim *progress*, not candidates *surfaced* (+ exponential backoff)

v0.4.29's B6 empty-pass cooldown only armed when a scan surfaced **zero** candidates
(`candidates_found == 0`). On a disk parked below the green free-space threshold whose
candidates are *all protected* — e.g. `/data/tmp` test fixtures full of `*.sqlite-wal`,
`.git/`, `.beads/` sacred markers — every ~50s scan surfaces hundreds of candidates that
are then all skipped, so `deleted == 0 / freed == 0` yet `candidates_found > 0`. The
cooldown was therefore cleared on every pass and never engaged: the scanner re-walked the
same tree back-to-back and pinned a core 24/7 (observed on ts2 — ~100 CPU ticks/s for
~2 days, contained only by the `CPUQuota` cap).

- **Cooldown now keys on reclaim progress.** `dispatch_top_candidates` reports how many
  candidates it handed to the deletion executor; a pass arms the cooldown when it
  dispatched **nothing** (`dispatched_this_pass == 0`) — covering both "found nothing" and
  the hot-loop case "found candidates but all protected/dampened".
- **Exponential backoff for sustained no-progress.** Each consecutive no-progress pass
  doubles the rescan interval, capped at 32× `min_rescan_interval_secs` (90s → … → 2880s),
  resetting to the base interval on the first productive pass. A perpetually-pressured-but-
  nothing-to-reclaim disk decays from one scan per base interval to one per ~32× instead of
  re-walking continuously.

Red/Critical pressure still bypasses the cooldown (disk-safety floor unchanged); the
deletion path and all protection logic are untouched. Verified live on ts2: daemon CPU
~100 → ~1.5 ticks/s, with backoff log lines firing (`… 427 candidates, 0 dispatched;
backing off rescans (consecutive=2, … ≥180s)`).

---

## v0.4.29 **[release]**

Compare: [`v0.4.28...v0.4.29`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.28...v0.4.29)

### Fixed — scanner hot-loop: bounded marker sub-walk, device-affinity gate, empty-pass cooldown

Ships the scanner fixes from PR #11 (`sbh-scan-affinity-and-bounded-marker-walk`, merged to
`main` as `13c5005` / `34957b6`). These landed **after** the published v0.4.28 release, so the
0.4.28 binary running fleet-wide never contained them — and on 2026-06-12 the scanner was found
hot-looping at ~100% of a core 24/7 on every orchestrator (one host's pass walked 218,186
entries / 7,160 top-level `/data/tmp` dirs in 356s, then immediately rescanned on a 5s poll).
Three independent fixes, **none of which touch the deletion path or weaken any safety floor**:

- **Bounded sacred-marker sub-walk.** The "protected candidate skipped" containment check that
  walks a candidate looking for sacred markers (`.beads/`, `.git/`, `*.sqlite3`, `*.db-wal`, …)
  previously ignored `scanner.max_depth` and full-walked million-file trees every pass. It now
  caps at `max_entries` (20k) with early-exit and **fails closed to PROTECTED on truncation** — a
  truncated walk can only strengthen protection, never weaken it.
- **Device-affinity gate.** Aggressive scanning triggered by pressure on a device is suppressed
  when no configured `root_path` actually lives on that device (e.g. `/` is full but every
  `root_path` is on `/data`), a situation the scanner can never relieve and would otherwise spin
  on forever.
- **Empty-pass cooldown.** New `scanner.min_rescan_interval_secs` (default 90s) enforces a
  cooldown after a pass that produced no deletions, so a steady state of all-protected candidates
  no longer triggers back-to-back rescans.

Verified on the trj canary (2026-06-02): CPU settles to 0–3% (was pinned ~100%), the
device-affinity backoff fires in production logs, `sbh clean --dry-run` enumerates 38,922 dirs in
10s with 0 candidates, and zero `auditd` DELETE events occur under `/data/projects`. 2,275 library
tests pass.

> Operational note: hosts that accumulate *thousands* of marker-bearing ephemeral test dirs under
> `/data/tmp` should still keep that directory pruned — the bounded walk caps cost per candidate,
> but a very large top-level dir *count* is still real work per pass. A periodic `/data/tmp`
> janitor and a longer `poll_interval_ms` are complementary operational mitigations.

---

## v0.4.28 **[release]**

### Added — `rch-cargo-home-*` cleanup matcher

rch (the remote compilation helper) stages an isolated `CARGO_HOME` per build in a
`rch-cargo-home-<host>-<pid>-<uuid>` directory; as of rch 1.0.38 these land under
`$TMPDIR`/`/data/tmp` and are left behind when a build dies. sbh had no matcher for
this prefix (`cargo-home-` and `.tmp_cargo_home_` did not cover `rch-cargo-home-`),
so these abandoned dirs were never reclaimed. Added a basename `Prefix("rch-cargo-home-")`
matcher (`ArtifactCategory::TempDir`, confidence 0.92), mirroring the existing
`cargo-home-prefix` rule. Matching is by basename, so it fires regardless of the
parent (`/tmp` vs `/data/tmp`). The narrow source-tree carve-out
(`is_obvious_build_artifact_basename`) was deliberately **not** extended, so the
hard `is_hardcoded_source_tree()` refusal still gates these dirs under any protected
source root — the matcher only affects scoring/age in tmp-like roots. Reviewed
adversarially: cannot match a source/repo/`.git` dir (trailing-hyphen prefix); no
change to deletion-scope floors.

---

## v0.4.27 **[release]**

Tag: [`v0.4.27`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.27) | Compare: [`v0.4.26...v0.4.27`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.26...v0.4.27) | 2026-05-27

- One commit over the unpublished v0.4.26 tag: the macOS active-reference mock paths are normalized so the platform test lane passes; no runtime change ([`53a7475`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/53a747501846319c24de314f97882fdc8a48d235)). For what v0.4.26 itself changed over v0.4.25, see the compare link.

## v0.4.25 **[release]**

Compare: [`v0.4.24...v0.4.25`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.24...v0.4.25)

### Safety floor — source-code deletion is now impossible regardless of config

**Background.** The 2026-05-16 fleet carnage wiped ~87 working trees under `/data/projects` on trj when the scanner's name-heuristic gave source-crate directories high artifact-like scores. The carnage repeated on a smaller scale on 2026-05-22 when sbh was re-enabled on the vmi worker fleet: synced source-crate stubs (1–10 KB, no `Cargo.toml` yet) were classified as deletable artifacts and `frankenterm/crates/frankenterm-core`, `frankenterm/crates/frankenterm-alloc`, `frankenterm/crates/frankenterm-topo`, and ~25 other crate dirs were deleted across vmi1149989/vmi1153651/vmi1156319/vmi1167313 before the operator caught it. No primary source was lost (vmis hold synced ephemeral copies and re-sync from trj on next rch job), but the bug means an operator who points sbh at `/data/projects` on a primary dev machine can lose actual source.

**Fix.** Two hardcoded safety layers were added to `scanner::deletion::preflight_check` that cannot be disabled via operator configuration:

- **`SkipReason::HardcodedSourceTree`** (preflight step 0, runs BEFORE the existence check) refuses paths inside well-known source-tree locations — `/data/projects/`, `/home/<user>/projects/`, `/Users/<user>/projects/` — UNLESS the candidate's basename clearly identifies it as a disposable build/cache artifact (see the carve-out list below). It also refuses, unconditionally with no carve-out, any path with an ancestor directory literally named `.git` (including the candidate itself being named `.git`). The match list is hardcoded and cannot be disabled by config.
- **`SkipReason::LooksLikeSourceCode`** (preflight step 5b, runs after the existing cargo-manifest veto) refuses any directory that directly contains a source manifest (`Cargo.toml`, `package.json`, `pyproject.toml`, `setup.py`, `go.mod`, `pom.xml`, `build.gradle`, `tsconfig.json`, `Gemfile`, `Pipfile`, `mix.exs`, `Project.toml`, etc.) OR direct-child source files (`*.rs`, `*.py`, `*.ts`, `*.go`, `*.cpp`, `*.swift`, `*.rb`, `*.java`, `*.kt`, `*.ex`, `*.exs`, `*.ml`, `*.hs`, `*.c`, `*.h`, `*.hpp`, `*.scala`, `*.clj`, `*.cljs`, `*.lua`, `*.jl`, etc.). Catches synced stubs that lack `Cargo.toml` and so slip past the existing `ContainsCargoManifest` veto. Direct-child only (no recursion). The check applies everywhere — even outside the hardcoded source-tree paths — so a stray `package.json` in an unexpected location still triggers a veto.

Both new skip reasons are routed through the existing "normal safety veto" log-noise filter so they don't flood the activity log with expected refusals.

### Artifact-basename carve-out — keeps sbh useful inside source trees

The broad source-tree refusal would otherwise block sbh from doing its main job inside operator-configured source roots (the setup wizard adds `/data/projects` to `root_paths` precisely so target/ etc. can be cleaned). The carve-out is a narrow allow-list of basenames that are unambiguously disposable:

**Exact match** (alphabetized): `.cargo-target`, `.next`, `.nuxt`, `.parcel-cache`, `.pytest_cache`, `.rch-target`, `.rch_target`, `.target`, `.tox`, `.turbo`, `.venv`, `__pycache__`, `build`, `dist`, `node_modules`, `rch-target`, `rch_target`, `target`, `venv`.

**Prefix match (each requires the trailing separator):** `target-*`, `target_*`, `.rch-target-*`, `.rch_target_*`, `rch-target-*`, `rch_target_*`, `.cargo-target-*`.

The separator requirement matters — an earlier draft used `.rch-target` as a prefix (no trailing `-`), which would have falsely matched names like `.rch-targetfoo` and exempted them from the protection. Each prefix matcher in the implementation requires its separator; bare basenames without suffixes are in the exact-match list instead.

A path under a protected root whose basename matches one of these IS deletable; any other basename is vetoed. This means `/data/projects/franken_node/target` gets cleaned, but `/data/projects/franken_node/src` (or `/data/projects/frankenterm/crates/frankenterm-core`, the actual 2026-05-22 incident) stays protected.

The `.git`-ancestor refusal is NOT subject to the carve-out — `/srv/code/.git/target` is still vetoed because the `.git` ancestor wins. The whole purpose of refusing under-.git paths is to protect git metadata; allowing artifact-named children would defeat that.

### Default scan roots are now safe out of the box

`ScannerConfig::default()` shipped with `["/data/projects", "/tmp", "/data/tmp", "/var/tmp", "/home", "/root"]` — three of those six entries hold source code or personal files. A fresh install that inherited defaults was unsafe. New default:

- `root_paths = ["/tmp", "/data/tmp", "/var/tmp"]` — only ephemeral temp paths.

`excluded_paths` is unchanged. `/data/projects` is intentionally NOT added to default `excluded_paths`: the setup wizard (`cli/wizard.rs`) actively adds `/data/projects` to `root_paths` when run, so excluding it would silently break wizard-generated configs (the walker would refuse to descend into the configured root). The hardcoded preflight refusal at deletion time — combined with the artifact-basename carve-out — is the real defense.

### Operator implications

Once v0.4.25 is deployed and sbh is re-enabled:

- The setup wizard's auto-added `/data/projects` root continues to be useful: `target/`, `node_modules/`, `.rch-target-*/`, etc. under it ARE cleaned up.
- Arbitrary basenames under `/data/projects/`, `/home/*/projects/`, or `/Users/*/projects/` (e.g., `src/`, `docs/`, `crates/`, `frankenterm-core/`) are refused at preflight even if the scorer marks them as candidates. This is the carnage-prevention guarantee.
- `LooksLikeSourceCode` (step 5b) provides a second-layer defense even outside the protected paths: any dir containing source manifests or top-level source files is refused regardless of where it sits.

If the carve-out list misses a basename you'd like sbh to clean (or includes one you'd like protected), it's an additive edit to the constant list inside `is_obvious_build_artifact_basename` in `src/scanner/deletion.rs` — no API change.

### Tests

Hardcoded source-tree refusal:

- `hardcoded_source_tree_matches_data_projects` / `_home_projects` / `_users_projects` — non-artifact basenames under each protected root are refused.
- `hardcoded_source_tree_skips_unrelated_paths` — `/tmp/junk`, `/home/ubuntu/.cache`, `/home/ubuntu/project` (singular), etc. pass through unchanged.
- `hardcoded_source_tree_matches_git_ancestor` — paths with `.git` ancestor (including the leaf case `/srv/code/.git` and `/.git`) are unconditionally refused.

Artifact-basename carve-out:

- `obvious_build_artifact_basename_exact_matches` — every entry in the exact-match list is recognized (covers all 19 bare names including the bare `.rch-target`, `.rch_target`, `rch-target`, `rch_target` variants).
- `obvious_build_artifact_basename_prefix_matches` — `target-*`, `target_*`, `.rch-target-*`, `.rch_target_*`, `rch-target-*`, `rch_target_*`, `.cargo-target-*` patterns recognized.
- `obvious_build_artifact_basename_negatives` — confusables (`targets` plural, `my-target`, `untargeted`, `nodemodules` without underscore, etc.) and real source basenames (`src`, `lib`, `tests`, `docs`, `frankenterm-core`, etc.) do NOT match. Includes regression cases for the prefix-without-separator class (`.rch-targetfoo`, `rch-targetfoo`, `rch_targetfoo`, `.cargo-targetfoo`, `targetfoo`) that an earlier permissive prefix matcher would have wrongly exempted.
- `obvious_build_artifact_basename_handles_no_basename` — `/` and empty paths return false.

Hybrid behavior:

- `hardcoded_source_tree_allows_target_under_data_projects` — `target/`, `node_modules/`, `.next/`, `__pycache__/` under `/data/projects/foo/` are NOT vetoed.
- `hardcoded_source_tree_allows_rch_targets_under_data_projects` — full rch per-job target paths are recognized via the prefix-match list.
- `hardcoded_source_tree_allows_target_under_users_projects` / `_under_home_projects` — carve-out applies equally to all three protected roots.
- `hardcoded_source_tree_still_vetoes_source_basenames_under_protected_root` — `src`, `docs`, `legacy_code`, working-tree root names, and the actual 2026-05-22 incident target (`frankenterm-core`) all STAY vetoed.
- `hardcoded_source_tree_git_check_overrides_artifact_carveout` — `/srv/code/.git/target` and `/srv/code/.git/objects/pack/target` are refused despite the artifact basename, because the `.git` ancestor check runs after the carve-out.

Source-code marker veto:

- `looks_like_source_code_detects_cargo_toml` / `_rust_files` / `_package_json` / `_python_files` / `_go_files` — positive triggers across languages.
- `looks_like_source_code_ignores_build_artifacts` — pure cargo `target/` dir is NOT classified as source.
- `looks_like_source_code_skips_unreadable_dir` — `read_dir` failure returns false (matches existing helper behavior).

Preflight wiring:

- `preflight_vetoes_hardcoded_source_tree` — step 0 fires for `/data/projects/frankenterm/crates/frankenterm-core`.
- `preflight_vetoes_source_code_dir` — step 5b fires for a dir with `package.json` + `index.ts`.
- `preflight_cargo_manifest_still_takes_precedence_over_source_marker` — locks in step 5 (ContainsCargoManifest) firing before step 5b (LooksLikeSourceCode) when a dir matches both, so a future refactor that swaps the order is visible in test diffs.

### Fleet status as of this release

This crate version is not yet built or deployed. The je fleet currently runs v0.4.24 with operator-patched `/etc/sbh/config.toml` (`root_paths = ["/tmp", "/data/tmp"]`). The config patch alone is sufficient to prevent the recurring scenario (walker never descends into `/data/projects`); v0.4.25 lets operators safely add `/data/projects` back to `root_paths` because the in-code defenses fire at deletion time — refusing source-shaped paths while permitting `target/` and friends.

## v0.4.24 **[release]**

Tag: [`v0.4.24`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.24) | Compare: [`v0.4.23...v0.4.24`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.23...v0.4.24) | 2026-05-17

### Fixed — release artifacts are verified against their matrix target

- v0.4.23 shipped the macOS aarch64 binary inside the Linux x86_64 tarball, so every Linux self-update failed with `Exec format error`. The release workflow now verifies each tarball's binary matches its matrix target before upload ([`b15e1e0`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/b15e1e0da3ac4cc8362f3e2af1a955bcd28a30ac)).

### Changed — log truncation sees the measured free space

- The v0.4.23 truncation hook mapped pressure levels to synthetic free percentages; it now receives the measured `free_pct` and opens files defensively ([`19d8814`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/19d88147ff7dc9e197c687718a74f01a6127fafb)); the non-UTF-8 filename test is gated to Linux ([`5854496`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/58544962980f0a6b9a8806c40f8c21399c8c2a32)).

## v0.4.23

Tag: [`v0.4.23`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.23) | Compare: [`v0.4.22...v0.4.23`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.22...v0.4.23) | 2026-05-14. A GitHub Release exists but carries no assets: the artifacts were mispackaged (see v0.4.24).

### Added — truncate-in-place for active append-only logs

- The 2026-05-13 fleet incident drove three hosts to 99% because the open-file veto refused to touch `~/.codex/log/codex-tui.log` while codex held it open (318 GB, 132 GB, and 81 GB). Active append-only logs are now truncated in place under pressure ([`508fe4c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/508fe4ca36c5f2d1b84994cba886142d8b733fe5)); the macOS docs record the v0.4.22 release ([`13abf49`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/13abf49953f98863c3e64a738c09dcc7d89583f1)).

## v0.4.22 **[release]**

Tag: [`v0.4.22`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.22) | Compare: [`v0.4.21...v0.4.22`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.21...v0.4.22) | 2026-05-12

- The release publisher and Homebrew tap updater download only `sbh-*` build artifacts, keeping the archive contract to the four build artifacts plus checksum sidecars. v0.4.21 had proven the gates and the signed, notarized builds but failed at publish ([`d8bfa92`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/d8bfa924a511ac02ad0644639ce8cf529d589144)).

## v0.4.14 **[release]**

Tag: [`v0.4.14`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.14) | Compare: [`v0.4.13...v0.4.14`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.13...v0.4.14) | 2026-05-12

### Fixed — macOS cross builds

- `libproc` generated its Darwin bindings with host-side cfg checks, so Linux cross builds for `aarch64-apple-darwin` failed before linking. Its process-list, pidpath, rusage, and region-path calls moved behind the existing `sbh_mach` platform crate ([`079553d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/079553d2cf14b99877f046ec1cd0836469978983)).

## v0.4.8 **[release]**

Tag: [`v0.4.8`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.8) | Compare: [`v0.4.7...v0.4.8`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.7...v0.4.8) | 2026-05-11

### Changed — macOS release trust verification

- The release workflow's raw `spctl` gate is replaced by validation of Apple's accepted notary log; the Unix installer and the self-update verifier require `codesign` structural validity plus the expected Developer ID Application authority and TeamIdentifier ([`081d3e7`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/081d3e7024f046ca6e67a62f614f637cae13608e), [`52b4c3d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/52b4c3d31399a08d8f671444e746e2f98a99ed4a)).

## Unreleased

Compare: [`v0.4.6...HEAD`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.6...HEAD)

### macOS

- **Document the macOS cleanup wins in concrete operator terms.** The Unreleased macOS docs now explain the real before/after space-recovery cases instead of only listing implementation details. Before this work, a Mac operator had to infer what was safe from Linux-flavored artifact language; after it, the release notes call out the exact macOS cleanup shapes and tradeoffs: `sbh` can rank a stale 12 GB Xcode DerivedData child after 24 hours without deleting the broad `~/Library/Developer/Xcode/DerivedData/` root, surface a 64 GB Time Machine local snapshot retention case with the exact `sudo tmutil thinlocalsnapshots / 9999999999999999 4` reclaim command, classify regenerated Electron caches such as `Cache`, `Code Cache`, `GPUCache`, `IndexedDB`, `Service Worker/CacheStorage`, and `vm_bundles` so an idle 8 GB app cache can be cleaned while active app state remains guarded, and detect forgotten `~/release-work/*[-_]buildroot` staging trees after 7 days. The real incident example is preserved: `~/release-work/mcp_agent_mail_rust_buildroot` sat idle for 11 days and held 39 GB.
- **Tie the release note back to the operator trust docs.** The macOS changelog now points readers to `docs/cleanup-rules-macos.md` for the exhaustive cleanup contract and `docs/macos.md` for platform behavior such as APFS retained snapshots, launchd service expectations, and Full Disk Access checks.

### Scanner

- **Recognize bare in-tree `.rch-target/` as a first-class rch artifact pattern.** Previously the bare directory names (without a per-job suffix) only hit the generic suffix rules — `target-suffix` (`Suffix("-target")`, 0.88) for the hyphen variants and `underscore-target-suffix` (`Suffix("_target")`, 0.92) for the underscore variants — so they inherited moderate confidence. Stats grouping in `extract_pattern_label` was also lossy: `.rch-target`/`rch-target` landed in the generic `*-target` bucket while `.rch_target`/`rch_target` fell through to the catch-all `unknown` bucket (the existing `*-target` and prefix-based rch checks didn't cover them). Adds four explicit `Exact` patterns — `.rch-target` (0.95), `.rch_target` (0.94), `rch-target` (0.93), `rch_target` (0.93) — with confidences set above BOTH conflicting suffix matchers so `classify()` picks them deterministically. Updates `extract_pattern_label` to group all four with their per-job siblings under `rch_target_*`.

### Daemon

- **In-tree `.rch-target/` dirs now bypass the tmp-only path gate during Orange/Red pressure.** A 117 GB `.rch-target/` under `/data/projects/franken_engine/...` left vmi1167313 stuck at 100% disk because (a) the directory wasn't under `/tmp`/`/data/tmp`, and (b) its mtime was bumped continuously by active rch builds — so the age veto fired forever. `should_fast_track_temp_age` now consults a new `is_named_in_tree_rch_target()` helper that whitelists the four bare rch patterns added above, letting the age fast-track apply to in-tree project mounts as well. The open-file check in the executor remains the real safety net for in-flight builds.

### Tests

- Adds 7 tests covering the new behavior end-to-end: classification of all 4 bare variants, pattern-label grouping, fast-track under Red pressure outside `/tmp`, no fast-track below Orange, and the negative case (a generic `target-suffix` match in-tree must NOT fast-track).
- Adds a static changelog coverage test for the macOS examples above so future release-note edits keep the concrete Xcode, Time Machine, Electron-cache, release-work, documentation, and Full Disk Access operator details.

---

## [v0.4.6] -- 2026-05-02 **[release]**

Tag: [`v0.4.6`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.6) | Compare: [`v0.4.5...v0.4.6`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.5...v0.4.6)

Fresh-eyes review of the v0.4.5 incident-fix commit caught two bugs:

### Daemon

- **Fix wrong remediation command in `[SBH-CONFIG-WARNING]` text**. The v0.4.5 message instructed operators to "Run `sbh service install`" — but no such subcommand exists. The actual command is `sudo sbh install --systemd --auto`. Anyone hitting the warning would have been sent on a wild goose chase. Updated to reference the real subcommand for both system- and user-scope installs.

### Tests

- **`deletion_report_tracks_not_writable_paths` skips when running as root**. POSIX `access(W_OK)` always succeeds for root regardless of mode bits, so `chmod 555` doesn't actually deny write — the assertion `report.items_skipped == 1` would fail. CI runs as non-root so the test still exercises the path; on root-owned shells it skips cleanly.

---

## [v0.4.5] -- 2026-04-30 **[release]**

Tag: [`v0.4.5`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.5) | Compare: [`v0.4.4...v0.4.5`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.4...v0.4.5)

Three independent bugs combined to let `ts1` (a 1.9 TB build host) silently hit 100% disk on 2026-04-30. SBH's daemon was running, scanning, and finding candidates — but every delete was failing with `NotWritable`, the scanner was timing out before enumerating the giant directories, the dampener refused to retry recently-deleted paths even as pressure climbed, and pressure tracking missed the root mount entirely. This release fixes all four root causes, surfaces the misconfiguration as an actionable warning, and ships safer defaults.

### Daemon

- **Surface `NotWritable` skips as a single actionable `[SBH-CONFIG-WARNING]`** instead of one log line per candidate. When the systemd unit's `ProtectSystem=strict` + `ReadWritePaths=` whitelist excludes a scanner root, every delete fails silently. The warning is rate-limited to once per hour per executor and includes concrete remediation (re-run `sudo sbh install --systemd --auto` or strip `ProtectSystem=strict`). Adds `not_writable_paths` to `DeletionReport`.
- **Repeat-deletion dampener now also bypasses on imminent danger** (urgency ≥ 0.85), not just at Red pressure. On TBs of disk under high build throughput, free space can drop from Yellow (14% free) to Critical (~0%) in a single poll interval, skipping Red entirely. The predictive controller's high-urgency signal now triggers the bypass — the dampener no longer sits idle while disk fills.
- **`check_pressure()` always includes `/` alongside configured `scanner.root_paths`**. When a user configured `root_paths = ["/tmp", "/data/tmp", "/data/projects"]`, the daemon stopped monitoring `/` directly. If those subdirs don't drive pressure (e.g. `/tmp` is tmpfs), the root mount could fill silently. Per-mount dedup makes this free when `/` is already implied.

### Scanner

- **Default `scan_time_budget_secs` raised from 300 → 900**. On agent-swarm hosts, `/data/tmp` can hold 10K–48K stale test artifacts (frankenlibc/fr_live_oracle fixtures, beads_mem temp DBs, etc). 300s let the scanner enumerate ~3% of such directories before aborting, so the actual disk hogs were never identified as candidates.

### Installer / Service

- **`default_read_write_paths` now probes for `/data` and `/data/tmp`** (only adds them if the directory exists, so unit doesn't break on hosts without `/data`). Universal on the agent-fleet machines this tool was built for.
- Auto-detect release asset format (raw binary vs tar.xz) so the installer works regardless of how the release was packaged ([`9a5782a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9a5782adeb50cbe268863e6076e92dd753f6db07))

### Tests

- Two new dampener tests: `repeat_dampening_high_urgency_bypasses_at_yellow` (regression) and `repeat_dampening_low_urgency_at_yellow_still_dampens` (sanity).
- New `deletion_report_tracks_not_writable_paths` test verifies the new bucket on Unix hosts (uses `chmod 555` on a tempdir parent).

---

## [v0.4.4] -- 2026-04-18 **[release]**

Tag: [`v0.4.4`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.4) | Compare: [`v0.4.3...v0.4.4`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.3...v0.4.4)

### Installer

- systemd's ignore-error prefix (`ExecStart=-/usr/local/bin/sbh`) is parsed to the binary path, and the user-scope error path reports correctly ([`7225f38`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/7225f38e3fdcdc70cd3ecb3b695f72c7df1073a8)).
- After a `--user` install, a system unit whose `ExecStart` points at a different binary is detected and synced, since most fleet machines run the system unit at `/usr/local/bin/sbh`; adds a rustfmt pre-commit hook ([`9a446b9`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9a446b90e512c002b69b98184ce82a7e0837326b)).

---

## [v0.4.3] -- 2026-04-16 **[release]**

Tag: [`v0.4.3`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.3) | Compare: [`v0.4.2...v0.4.3`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.2...v0.4.3)

### Scanner

- Structural rescue uses graduated confidence: 0.75 with three or more cargo markers (`.fingerprint`, `deps`, `incremental`, `build`) versus 0.55 for fewer, and `.rch-target-` is a recognized pattern ([`6323bd8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/6323bd8deb709bf719b2c1909a1832d861c636ae)).
- `cmd_result_to_artifact` is gated behind the `tui` feature ([`0e3506b`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0e3506b0ce0743173bd431501398ab0496d4027f)); the alternate `target-local/` cargo target directory is ignored ([`a99cfd6`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/a99cfd61720fc0ad5d8b6db7e29b3fc8c08f5ddb)).

---

## [v0.4.2] -- 2026-04-07 **[release]**

Tag: [`v0.4.2`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.4.2) | Compare: [`v0.4.1...v0.4.2`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.4.1...v0.4.2)

First published release after the v0.3.x series; v0.4.0 and v0.4.1 were tagged only.

- `x86_64-apple-darwin` builds on `macos-13` (Intel), since `macos-latest` became ARM64; `fail-fast: false` so one target's failure no longer cancels the others ([`e50bac0`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/e50bac0324840e9bf38d49cfc6ea46a563617d23)).

---

## [v0.3.17] -- 2026-04-01 **[release]**

Tag: [`v0.3.17`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.3.17) | Compare: [`v0.3.16...v0.3.17`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.3.16...v0.3.17)

### Installer

- The installer hardcoded `.tar.xz`, but v0.2.8+ shipped raw binaries. It now probes the GitHub API for the actual asset format, handles both, and falls back to `cargo install` when no artifacts exist (closes #8) ([`9a5782a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9a5782adeb50cbe268863e6076e92dd753f6db07)).
- The `SHA256SUMS.txt` lookup matches the asset name as an exact field so `sbh-linux-x86_64` cannot match `sbh-linux-x86_64-musl` ([`0367ca3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0367ca3a89d20b75e9995ecd8afa755aee8135fc)).
- The nightly toolchain is unpinned to rolling latest for this verification release ([`2e7d05c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/2e7d05c10da781baccc8b088862abcdff4683743)).

---

## [v0.3.16] -- 2026-03-15

Tag: [`v0.3.16`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.3.16) | Compare: [`v0.3.15...v0.3.16`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.3.15...v0.3.16)

This tag has no corresponding GitHub Release. It decouples the CI release pipeline from the quality gate so releases are no longer blocked by unrelated gate failures.

### CI / Build

- Decouple release builds from quality gate ([`44f26a4`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/44f26a40792268ad6e40148bd5d36a90fc7968c9))
- Bump version to 0.3.16 for release ([`0d85778`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0d8577845bb2bb69ee2de8c23d3343123b6b544d))

---

## [v0.3.15] -- 2026-03-12

Tag: [`v0.3.15`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.3.15) | Compare: [`v0.2.8...v0.3.15`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.2.8...v0.3.15)

This tag has no corresponding GitHub Release. It covers all development from v0.2.8 through v0.3.15 -- a rapid series of production-tuning point releases (v0.3.0 through v0.3.15) that were not individually published. Version numbers v0.3.6 and v0.3.9 were skipped. The intermediate version bumps are noted in subsection headers below.

### Prediction Engine (v0.3.0)

- **Burst detection in EWMA rate estimator**: two-factor burst detection (rate acceleration + magnitude) prevents the predictor from extrapolating transient spikes into false exhaustion forecasts ([`6516579`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/6516579b58ce5496e72a1aea0b390840b56c0b06), [`e00c4e3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/e00c4e3ee36cd757c148a316d8dff1399b97425e))
- **Prediction scorecard**: tracks prediction accuracy over time, solving the self-defeating prophecy problem where successful interventions make the predictor look wrong ([`c0dcc23`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/c0dcc239a14e36a6d82f3b20be81fb96037303c1))
- **Burst-aware prediction gating**: predictions during detected bursts are suppressed or confidence-degraded ([`392a250`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/392a250ce0c4b9e2c08b96b45bc4fbf276719b8d))
- Move `burst_min_confidence` to `PredictionConfig` for cleaner configuration hierarchy ([`061e33d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/061e33dba15ca2203a284c153d97160a29a6c82e))
- Make `CalibrationBreach` advisory-only, lower escalation threshold to Yellow ([`7f121e5`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/7f121e50493d5d86342338ef3ee1d4a1a3b76ec9))
- Exclude TUI feature from CI/release builds and enable `workflow_call` ([`61efc64`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/61efc6425268ef5ec66aae9099266403eddb885e))

### Production Stability (v0.3.1)

- **False-alarm suppression**: daemon no longer fires notifications or escalates policy during genuinely idle periods ([`120a5b9`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/120a5b9555a5d49aa14f64586575decb59917fc7))
- Scan timeout tracking and circuit breaker backoff log ordering fix ([`55857bf`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/55857bf9a1c3c1fdd02337c38b1ffc034faec6c1))
- Operational improvements for scan efficiency ([`57e8bf5`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/57e8bf54785dc19359a2993842b16784871b88db))
- Add missing `reason` field in predictive policy and fix boundary condition ([`4f18448`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/4f1844899e3b9015f04cf6b8a7d5fe2309460c0c))
- Regression test for green-pressure fallback recovery ([`194fce3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/194fce30555d56469476388f092f4bee8835362c))

### Calibration Guard Hardening (v0.3.2)

- Suppress calibration breach log spam and guard trigger deadlock ([`161ac4a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/161ac4a102ffd6b595974b87151f13dd795645de))

### Predictive Warning Gates (v0.3.3)

Five incremental fixes to prevent the predictive warning system from triggering false alarms on healthy disks:

- Implied-rate sanity gate + breach log suppression ([`b35eabc`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/b35eabcd135da3a39534c0928e2cd9d4c3418094))
- Hard gate for predictions showing >50% free space ([`9cc27a1`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9cc27a1f551732579714bdc4585d333a8a43a44d))
- Persist `recalibration_count` across clean windows ([`e07c6d4`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/e07c6d4f98e1553bfcf8e793371d2fdb717fe63c))
- Move hard gate before burst-aware path ([`5c2553d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/5c2553d7836f6b145b9efbfe3cbb1c42bf891e55))
- Gate `check_predictive_warning` on predictive policy result ([`a052990`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/a052990a42a1ceb9c0703ff0a5da9f0f46e30be6))

### Burst Detection + Guard (v0.3.4)

- **MAD-based burst detection**: uses Median Absolute Deviation instead of standard deviation for robust outlier identification ([`ded16b5`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/ded16b561b86abd8aefb7b157add63d1a488ecb4))
- Burst-aware guard with median-rate cross-check to prevent false guard triggers during legitimate activity spikes

### Decision-Theoretic Guard (v0.3.5)

- **Multi-level PressureLevel enum**: replaces boolean `pressure_is_green` with Green/Yellow/Orange/Red/Critical levels for fine-grained policy scaling ([`7e5dfe2`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/7e5dfe2a2f8dd27fdbc23b63035f622c28be5eca))
- Decision-theoretic guard override breaks policy rejection deadlock where the guard penalty prevents all deletions even under rising pressure ([`647c574`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/647c574e7388595755eb5cc779ee4b56bd9ec869))
- Rate-limit guard observations to prevent high-frequency tick flooding ([`00e2f78`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/00e2f78a33d2a68093ae13854c150e57d3f85209))

### Yellow Pressure Fixes (v0.3.7 / v0.3.8)

- Fix Yellow-pressure rejection deadlock and suppress Green false alarms ([`d969599`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/d96959981dbcf15edad91fcb8bf9f3dc2246aeb4))
- Extend prediction and guard-trigger suppression to Yellow pressure ([`dce72c6`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/dce72c625e812bb5ecf64209dae6cf1b0ec7d304))
- Reduce guard penalty deadlock at Yellow pressure and suppress false alarm notifications ([`a00c77b`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/a00c77ba66138c6e73c7e0d339bdba8d5a79e86b))
- Tune guard penalty scaling, suppress Green-pressure predictions, reduce log noise ([`97df2d0`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/97df2d020aaa366458f271afaa95f76bfad1c125))

### Calibration + Diagnostics (v0.3.10 -- v0.3.12)

- **Directional calibration guard**: only triggers on predictions in the dangerous direction, ignoring benign miscalibrations ([`0e150dd`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0e150ddc5770715ae2989722941f4bcbe0b6a0f2))
- Widen idle noise threshold and bound `rate_danger_ratio` denominator to prevent division-by-near-zero ([`17bc885`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/17bc88598f0606fa0aa61e18541b6c550bc450bc))
- Double `min_observations` to 60 and fix scanner candidate count reporting ([`a188332`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/a1883327a823467b512503780698c5822f8d841b))
- Reduce log noise and improve e-process penalty scaling ([`181518d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/181518da26887575f5631be271977d134d8d19c8))

### Scanner Hardening (v0.3.13 -- v0.3.15)

- Suppress `HOME`-not-set warning under systemd where `$HOME` may be unset ([`33a973a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/33a973a2e6d7b45455f9beb638bf947b870b5175))
- **Scanner never treats git project roots as deletion candidates**: directories containing `.git` are unconditionally protected regardless of scoring ([`bc15173`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/bc1517363c276879ec65a9399bf7dae7ebbec919))
- Add Claude session cache pattern (`~/.claude/`) and improve deletion diagnostics ([`582f365`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/582f3658a4eff7c0ccc6e41c4a8068296bd5c3dd))
- **Depth-3 artifact scanning**: walker descends up to 3 levels into directories for pattern matching with breakdown logging ([`ea8e5c0`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/ea8e5c00d6c7039478a679a5367f3567449cc6d3))
- Optimize git directory detection cache and suppress cross-platform dead-code warnings ([`75b3716`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/75b3716fe7b27f6cb3b20aa205d8dfd07c0c3698))
- **Heartbeat, cancellation, and backpressure in directory walker**: prevents unbounded memory growth during large scans and allows clean daemon shutdown ([`9c3ba84`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9c3ba84508d090dc2388faa379a2058180fba8cc))

---

## [v0.2.8] -- 2026-03-01 **[release]**

Tag: [`v0.2.8`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.2.8) | Compare: [`v0.2.1...v0.2.8`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.2.1...v0.2.8)

Critical production fix release. The daemon was becoming non-functional on most deployed machines due to a cascade of safety mechanisms triggering during green pressure (plenty of free disk space), which paradoxically blocked cleanup when pressure eventually rose.

Version numbers v0.2.2 through v0.2.7 were skipped; development proceeded directly from v0.2.1 to v0.2.8.

### Policy Engine

- **Green-pressure suppression**: guard-triggered FallbackSafe entries suppressed when disk pressure is green -- miscalibrated predictions are harmless when no deletions would occur ([`474f700`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/474f7009694c7c33dc25b47bed9a820c74174e4b))
- **FallbackSafe deadlock broken**: emergency escalation to Enforce mode with grace period when FallbackSafe has persisted too long under sustained pressure ([`8ddddb0`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/8ddddb07651a40f70b930cbe3c54a85afebeaecf), [`103957e`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/103957eb843c3ad61caa2c8f40103880f53446a3), [`006ef34`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/006ef342f947b35bb6baacc7c94ff750a9ff1727))
- **Anti-thrash cooldown**: rapid mode oscillation (canary/FallbackSafe) dampened with minimum dwell times ([`82f9d9d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/82f9d9d122ec4a00d8b4b4bf566d4949cc946a2d))
- Canary budget exhaustion pauses deletions until next hour instead of locking down the entire engine ([`82f9d9d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/82f9d9d122ec4a00d8b4b4bf566d4949cc946a2d))

### Scanner + Patterns

- Recognize `rch_target_*`, `rch-target-*`, and `target_codex*` build artifact directories from remote compilation and Codex agents ([`bf03a78`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/bf03a782c1ca681ce8cf775989366e5685a5f2f1))
- Add `/data/tmp` and `/var/tmp` to default scan root paths ([`1f706dd`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/1f706dd324809a6baca54a7ebe28ffcf2ae41aeb))
- Configurable `scan_time_budget_secs` (default doubled from 60s to 120s) ([`1f706dd`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/1f706dd324809a6baca54a7ebe28ffcf2ae41aeb))

### Daemon

- **Zram false-positive fix**: high zram usage with plenty of free RAM is normal compressed-memory behavior, not disk thrashing ([`9b81294`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9b81294b8213f772574eca7fc2ca45a7c5f0e66f))
- Correct swap thrash detection inversion and add prediction jitter confidence tracking ([`7999715`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/7999715a91de716a612b529232af539470615cb2))
- Cap predictive warning severity by confidence level -- 1% confidence no longer triggers CRIT ([`3130ce1`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/3130ce1cf3d843210a400baf4626ecd20f38ae86))
- Rate-limit scanner saturation messages to once per 60 seconds ([`9b81294`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9b81294b8213f772574eca7fc2ca45a7c5f0e66f))

### CLI

- **`sbh log` subcommand**: read and tail the JSONL event log with `--follow` and `--type` filtering ([`9e46a58`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9e46a586aadf5cca5c2d15e19e0fd0870c9ce616))
- Cross-user daemon detection via systemd/process scan when config paths differ between root daemon and non-root CLI user ([`9e46a58`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9e46a586aadf5cca5c2d15e19e0fd0870c9ce616))

### Platform + Service Management

- Gate `--systemd`/`--launchd` by platform before ballast provisioning ([`c49ec5d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/c49ec5d81dbca1708ece01ca4f55c534cf4a3f72))
- Require root for system-scope systemd with clear guidance ([`14e4596`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/14e45966217579706c6f01f491c92a434c7fe2b2))
- Auto-detect non-root on macOS and use user-scope launchd ([`3615ed5`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/3615ed5444e435fef2f7b111ef165ed70e17e6e5))
- Use `root:wheel` for chown recommendation on macOS ([`9d37d47`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9d37d47ac5b0e081cf83acd540c03ce9a6d2b076))

### TUI

- TUI gated behind optional feature flag + walker cancellation token ([`97ea033`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/97ea03311dfd57446039a77875770bea08ece7ff))
- Signal interception for TUI terminal session ([`39ea6a0`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/39ea6a046e3345ac511cf3d17bae3840f113c66b))
- Explicit lifetime annotations on TUI styled rendering functions ([`134833c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/134833c2422f217e09e51519941e728da06e588d))
- Switch ftui dependency from local paths to crates.io v0.2.1 ([`f41259c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/f41259c86d5c012cb1efc38d9123baab6b6c04f2))

### Licensing

- License updated to MIT with OpenAI/Anthropic Rider ([`658fe36`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/658fe363b81fcde40e3ad8ad4e6799238898aa0c))

---

## [v0.2.1] -- 2026-02-17 **[release]**

Tag: [`v0.2.1`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.2.1) | Compare: [`v0.2.0...v0.2.1`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.2.0...v0.2.1)

### Predictive Cleanup

- **Predictive cleanup policy**: per-event throttling in the daemon prevents redundant scans ([`fb601b3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/fb601b369d11aa1014af3fa8ce451388e4bbe13d))
- Suppress bogus predictions and fix wrong mount path in state/logs ([`28e0c4e`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/28e0c4eab8ea56c161e321e5072fc41d86300421))

### TUI

- **TUI rendering overhaul**: enhanced theme, widget styling, and dashboard rendering ([`b5d7794`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/b5d77940bce1f19e0519825b388ad4619859bf3e))

### Agent Integration

- Agent skill definition (`.claude/skills/sbh`) for AI agent integration ([`ddd5045`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/ddd5045c5f4838e0982443f8637db33108a73f35))

### Bug Fixes

- Resolve clippy lints, compilation errors, and swap-thrash logic bug ([`fde0f2b`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/fde0f2bc7120c9118bd55569355938ad84328616))

### Tests

- Merkle index integration and symlink loop reproduction tests ([`a7eefac`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/a7eefac4c8c320ddddcc68ee854a4df6b8b1bfe6))

---

## [v0.2.0] -- 2026-02-16 **[release]**

Tag: [`v0.2.0`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.2.0) | Compare: [`v0.1.0...v0.2.0`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.1.0...v0.2.0)

Massive release adding the interactive TUI dashboard, extensive hardening from deep code audits, cross-platform fixes, and a full test suite overhaul. 170+ commits between v0.1.0 and v0.2.0.

### TUI Dashboard

- **Full interactive TUI** with 7 screens: Overview cockpit, Timeline, Explainability, Scan Candidates, Ballast Operations, LogSearch, and Diagnostics ([`429c1a3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/429c1a3de91a45015602ee997c18f2ee90c1ceee), [`dd8a8c1`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/dd8a8c1d57a3529723b89c5cb7f8e8628a5257e1), [`40a219d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/40a219d6876e41d2e6885772a2193caaa1cc7dca), [`f1b7dfc`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/f1b7dfc3b38bc3aec561476d7df0c29456ad914d), [`054ed6a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/054ed6ad5fd33faae94f7cb833c759f7b0198a7a))
- TUI compiled unconditionally at the time; it then became the optional `tui` cargo feature, off by default, and since 2026-09 (bd-rc-master-ajg1.4.7) `tui` is in the default feature set again ([`25388e8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/25388e80cc4de24ec24ca43629695ff5bf123aaf))
- Migrated from crossterm to ftui with layout engine, theme system, and rich overview rendering ([`4cc1010`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/4cc1010e1fb7513c71f20bcfc295270bc4665c14))
- Panic-safe terminal guard prevents TUI crashes from corrupting the terminal ([`c0d305a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/c0d305adf6a52358f08418ae38dcd1a2b7c142dd))
- Frame-based rendering pipeline ([`0d0b5d2`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0d0b5d2c3ee2f147c6ab9f8068d42e9733c4b3f8))
- Guard against zero-width terminal panics ([`b9f118d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/b9f118dbd5f1f7790876f1e90a2e9f37f5f10576))
- Synthesize ballast volumes from daemon state for inventory display ([`daeac2c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/daeac2c4f795e3378b61fd9506e180f657554b3d))
- Interactive pane navigation with mouse support ([`429c1a3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/429c1a3de91a45015602ee997c18f2ee90c1ceee))
- Schema-shielding layer for dashboard data models ([`373803c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/373803c933ef097c51343744c8e105b724795502))
- User preferences model for dashboard ([`bf54cf8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/bf54cf8905f7fdc90e8cc718b221d259125b3716))
- Incident workflow shortcuts with playbook overlay ([`167d46c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/167d46c78bda169e739054d9aaa819ddf5d9863f))
- Responsive layout builders for all dashboard screens ([`2de84f3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/2de84f325205eee5956afbe6f5a8f5233659e60c))
- Command palette and breadcrumb rendering ([`c4a41e4`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/c4a41e4abb81eb5ae02503b14c527560b1fd8d04))

### Scanner + Scoring

- **Production 0-deletion bug fixed**: rebalanced Bayesian decision thresholds that caused no deletions across the entire fleet ([`d6bbd81`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/d6bbd814f8c4c47ed66e916b481f34d15d5914b6), [`e5987f9`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/e5987f909fb8d4172c33614bcbfb4b16c55bbc0f))
- **Queue starvation fix**: 15K entries/0.5s vs 17/60s ([`3bb9232`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/3bb9232de1a3cb7cf848589abf54ca0bae32d573))
- Cap per-dir iteration at 2000 entries + deferred child dispatch ([`fd1e197`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/fd1e19799bdad38805d36d4f471394a20949e32c))
- Parallelize `/proc` scan, optimize walker hot path ([`96ed3da`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/96ed3dad9c0d814f53b5d74d422835c509c2db5c))
- Reorder location checks so `.tmp_` and `.target` match before generic `/target` ([`f2b0b7d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/f2b0b7d9488b67651bac02b8009cb882d7567c3d))
- Consolidate and simplify builtin artifact patterns ([`5e93e15`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/5e93e158b81abe3eb974b95a6febc62c0d03d069))
- Case-insensitive pattern matching ([`9e789f3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9e789f37f44b086b27bba5651c4a8d9eca487175))
- Defer open-file checks to post-scoring for faster scan startup ([`dd2ccc2`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/dd2ccc2ff9c00e856d25aa9acee712a5c515a445))
- Populate per-root scan duration for VOI scheduler IO cost ([`ae6808d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/ae6808dda8b1f0283922644c6252b68ef4c3847d))
- Improve pattern confidence scores and predictive warning escalation ([`db2acc4`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/db2acc44022225ed3e1534237eec6e536c572028))
- Memory/swap diagnostics and expanded artifact detection patterns ([`139a70d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/139a70d07a6a9260dd9b4c97364a92a1424edc27))

### Daemon + Policy Engine

- **Scanner deadlock resolved** that caused 0 scans on all production machines ([`7d87a75`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/7d87a75620eb204de17ce5302209d2bffd0ac120))
- Per-mount release tracking, incremental release logic, and project-root protection ([`ea36631`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/ea36631b07a312aff3d4aac5ff614e96893ea1d5))
- Gradual ballast replenishment and cumulative release targets ([`2b1309e`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/2b1309e9d79dd44e7693a81514a5a7c6a10ba91c))
- Repeat-deletion dampening to break agent rebuild loops ([`ffb7fdf`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/ffb7fdf2f3a926c17c3b31ea89b491f1346cae64))
- Swap-thrash detection and temp artifact fast-track deletion under pressure ([`301543e`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/301543e07ea7ec56452c58ca3cd1b93b9c47a9b0))
- PID slow-decay hysteresis steps one level at a time instead of jumping to raw ([`e3b8087`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/e3b8087654026cf7b0446b45fb4fe6aad20ca0cc))
- Propagate `poll_interval`, prediction disable, and notification config on SIGHUP reload ([`f6124d8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/f6124d8812a12bcbea30440628a1c99c8dcdc20d))
- Trigger root filesystem scan on special location pressure ([`fd683b3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/fd683b30f4fad79e4be4d5a4642e51f26064e356))
- Production reclaim failure resolved ([`c289bca`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/c289bcafbc55650f55d263ea28157621a06f6247))
- Constructor sets correct `pre_fallback_mode` and `fallback_reason` for kill_switch ([`fbd3070`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/fbd30704d8fce980aadfdff040e7297516f9851f))

### Security + Hardening

- Hyphen injection guard, ancestor-set open-file detection, composite index ([`5e0a2db`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/5e0a2dbd15fef1027b5a0812ca3f3aacb9721f80))
- Security hardening: ballast release rework, walker streaming, idiomatic Rust modernization ([`745d119`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/745d1192874d95946b2c5a30abf1f60f20721cd7))
- Multi-volume ballast, inode-based open-file detection, Cow allocation reduction ([`31b165c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/31b165cf3628cfdec3764f8b1350a495843ef90a))
- Correct `glob_to_regex` for `**/` pattern boundary matching ([`817028c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/817028c2bda2b5c7b686f708f266868c97ebd40d))
- VOI config extraction, decision record `effective_action` ([`9e789f3`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/9e789f37f44b086b27bba5651c4a8d9eca487175))
- Design-level hardening from deep audit: notification throttling, atomic config writes, PID derivative low-pass filter ([`c67fc37`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/c67fc37aa0a9eaec42516b43b4765571211b0cb1))
- Handle JSONC block comments in root-brace parser ([`e39e9d1`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/e39e9d1ba1f6d39f05e9def65c3967cb420de0d7))

### CLI

- Cap help text width at 100 columns ([`a18b8fd`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/a18b8fd1f565cf44d816fa16788259d86d1383fb))
- Cosign v2 identity flags + `is_writable` parent dir check ([`4ca87af`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/4ca87afb3019aa57dd5521c9ea9cbc48f6697835))
- Implement actual curl-based asset download and robust build-dir creation ([`14f0afc`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/14f0afc2176b58e19329232d33638a7f90f1e982))
- 6 bugs from deep audit: mount check, zombies, template, deprecated keys, `bytes_freed`, writable ([`0306e6b`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0306e6bb87f73d9ff8bf05221c8b132126052a33))

### Logging

- Circuit-breaker logic improvements and rotation resilience ([`80708cd`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/80708cd945eb9fe65adf667b44b1038a91bb7058))
- Failure-injection test suites for self_monitor and JSONL logger ([`11bfb22`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/11bfb22ad843b3bcb3c2e4e892f57168f19d357d))
- `.tmp_target` pattern, shutdown sentinel, auto_vacuum conversion ([`a50adb8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/a50adb85d8cdb86a97f420e887a27c0de295fe90))

### Platform

- Stats module: push pattern extraction into SQLite custom function for server-side aggregation ([`caed1d1`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/caed1d1057e0f41fce74978e856945bb483df1cb))
- Backup dir fallback, UTF-8 path truncation, RateHistory div-by-zero fix ([`748283f`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/748283f46a199d95d55b8a5ebef19b1dfde7abaf))
- CoW filesystem fallocate bypass + VOI budget=1 fix ([`2e00c1a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/2e00c1a8d14942a6d9dcd72f6341a7ed16939e36))

### Tests

Extensive test suite expansion as part of the TUI dashboard rollout:

- 37 snapshot/golden tests for dashboard screens ([`af667b5`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/af667b5d5ca7f77a3b75ef84556903b627a89463))
- 44 fallback/rollback verification tests ([`0b44620`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0b4462097b50ef82df5e817fca90a5c5fd30a986))
- 31 integration tests for dashboard CLI and state-file contract ([`f4978e8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/f4978e833e2362cd28126321a8ee4fe6dac2d59b))
- 22 unit tests with 10 duplicate test name fixes ([`5343369`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/53433691fe18b72129e34c6b493d34773db03221))
- 8 property tests for scheduler/overlay/history/detail invariants ([`7088195`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/708819583fa0b70dbd02dfd65d4f516795508924))
- Property-based tests for reducer invariants ([`ae3925a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/ae3925a89e0c45a145d551210d0c23301ef6252c))
- Stress/performance test suite ([`81557a6`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/81557a66d7e6f854e9e9f4eaf7b1088579cc11d9))
- Deterministic replay regression suite ([`5491318`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/549131863426935ddf18ddf7dc1065901e2aa43e))
- Parity harness covering all 18 contracts ([`43f24ae`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/43f24ae70dcf8e22779d4826b7c8879d241f09b1))
- 9 comprehensive e2e dashboard test cases ([`a3f093a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/a3f093abd7a371a6f55d2b33b7c045f5fc4b57cc))
- Scenario-driven dashboard e2e drills ([`ef0c42d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/ef0c42d4c43c03572038cfc582e9b44abecccd46))
- Operator workflow benchmark validation ([`0ade1bf`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0ade1bf135e9e24dd8221ede8f3cf1932e5f4862))

---

## [v0.1.0] -- 2026-02-15 **[release]**

Tag: [`v0.1.0`](https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.1.0) | Compare: [`91a5e28...v0.1.0`](https://github.com/Dicklesworthstone/storage_ballast_helper/compare/91a5e28...v0.1.0)

Initial release of Storage Ballast Helper -- a cross-platform disk-pressure defense system for AI coding workloads. 60+ commits from repository initialization to first tagged release.

### Core Monitoring

- **Continuous disk pressure monitoring** with EWMA forecasting and PID controller
- **Three-pronged defense**: ballast file pools, artifact scanner, special location monitor
- **Predictive cleanup** with configurable confidence thresholds
- Self-monitoring with health integration ([`76ae80c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/76ae80c186af5117db6b29e69f60138f1f041a0c))

### Scoring + Safety

- **Multi-factor scoring engine** for safe artifact cleanup with deterministic ranking
- **Decision-plane policy engine** with shadow/canary/enforce modes and evidence ledger ([`52a0877`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/52a087791b4eb606bfcc132fa80e4eb86c9f24c0))
- **Hard safety vetoes**: `.git` directories, protected paths, too-recent files, open files
- Canonicalize paths in protect/unprotect to prevent symlink traversal ([`b4e9412`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/b4e9412060c70c3a06eab47e92107a8c8f14e80b))
- Guard ballast size calculation against integer overflow ([`5ef86fe`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/5ef86fe03eb424e1dd2af5c944c53fcafabd28cd))
- 0o600 permissions on ballast files, log files, state files, merkle checkpoints ([`b7ebeb4`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/b7ebeb4eb7b2499dd6c2e96e15daf0ac30a6ba5e), [`848211d`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/848211d80e3adf5a7dae8dcdb4ebd26eaab58ac8), [`49a01f8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/49a01f8badf1e4e118e5af04a7a5994156e1e3ee), [`fe765c9`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/fe765c98a7ecda457eb18e5d5b7f1cc4afb3f316))
- Reject ballast `file_size_bytes` below 4096-byte header size ([`07654a4`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/07654a4a7ff1e165d7da08dcde4e52d3e2ffdc42))
- Validate protected_paths glob patterns at config load time ([`6d9813e`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/6d9813e8c3bc33c3373bf86a5dce57f1d4bd4d87))

### CLI Commands

- `sbh check` -- inspect pressure and forecast
- `sbh scan` -- run cleanup scan and review candidates
- `sbh clean` -- execute safe cleanup with confirmation
- `sbh emergency` -- zero-write emergency recovery mode
- `sbh ballast provision` / `release` / `replenish` / `verify` -- per-volume ballast management
- `sbh protect` / `unprotect` -- project protection via `.sbh-protect` markers
- `sbh explain` -- show decision evidence and rationale
- `sbh stats` -- storage trend statistics
- `sbh blame` -- identify top space consumers
- `sbh dashboard` -- text-mode dashboard with pressure gauges and sparklines ([`c5992fc`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/c5992fc4e56efe0a3bf73a3b09e448b40dc8eb90))
- `sbh install` / `uninstall` -- systemd/launchd service integration
- `sbh setup` / `bootstrap` -- migration self-healing and VOI scan scheduler ([`d4da084`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/d4da08410c3bb038537ec3466b93d47d4a317b2d))
- `sbh tune` -- tuning recommendations
- `sbh update` -- sigstore bundle verification and install/update with backup/rollback/prune ([`7f57b7f`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/7f57b7fa63e012027137b334b2c43ba9e5c705f9), [`6c81f3a`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/6c81f3ace37b1f90118c423b85d8c061edc5713d))
- Asset management and from-source build modules ([`0560d66`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/0560d66de886aae15b22f88eedd7a9b890829dc2))
- Deterministic offline bundle builder with strict path-safety guards ([`e00b892`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/e00b89253c6df5c6cdee753612026b1ab97bcbca))

### Daemon

- Systemd and launchd service manager integration ([`62ba3e1`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/62ba3e183d0e8e9617afee1f64d429db424a0ab0))
- Coordinator for scan/cleanup/ballast orchestration ([`5f0176b`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/5f0176b8405cafc86c92b80d6db8ba31c2d171bd))
- Worker reporting, shared config, rendezvous channels ([`32d1fae`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/32d1fae41b2dafe76a6c2b7ed4b54281dfbe7e9b))
- Stale daemon detection, early ballast release, recursive inode scanning, predictive target floor ([`83603d7`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/83603d7be423aa3e5f17c7df1100dc5cf5fa182e))
- Poll interval validation, prediction bounds, monotonic heartbeat ([`c5e53d5`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/c5e53d57fc2c6f6b8f398d8c8c103a4cb3c69c4e))

### Observability

- Dual logging: SQLite + JSONL with full explainability
- Decision records with traceable evidence and rationale
- SQLite recovery mechanism and new activity event types ([`af00f9b`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/af00f9bd8f74da3a9fd8a1b3e7cd37cc4fbdaa99))
- Dropped log event surfacing in state.json ([`98891e8`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/98891e81d3cfa90a9379099bad3e5a2f3ce5d03e))

### Platform Abstraction

- macOS `statvfs` type mismatch fix for cross-platform builds ([`e78e3a1`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/e78e3a1cfaa62895a904eca82970c9e848cf8a43))
- Parse meminfo unit suffix instead of assuming kB ([`085238b`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/085238b68ee469a8f299e4b711b6e88856baac77))
- Decode all octal escape sequences in mount paths ([`0156847`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/01568478042c67c655d51e01fb37e11e59c256e6))
- Windows PowerShell installer ([`3bcd099`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/3bcd099c26d15956206b12ffd032f7fb933d6b48))

### Build + Safety Constraints

- `#![forbid(unsafe_code)]` in both `lib.rs` and `main.rs`
- No async runtime -- OS threads with `crossbeam-channel` and `parking_lot`
- Pedantic + nursery Clippy lints enabled project-wide
- Deterministic builds: `opt-level = "z"`, LTO, `codegen-units = 1`, `panic = "abort"`, stripped
- Linux x86_64 and macOS arm64 release artifacts

### Tests

- Decision-plane proof harness with 26 tests ([`a3eaade`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/a3eaadee8d494c3b257ef8562bb1f3b0d582ca05))
- Full-pipeline integration tests ([`972ab33`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/972ab33bbe2a26109bcef01bcc9041466203869e))
- 105 unit tests across 5 installer/CLI modules ([`2c94431`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/2c9443161987a5676e8e9ccaf5b693a7f4d6e3c4))
- 8 extreme-pressure stress scenarios ([`f38b96f`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/f38b96f01001c0e93c473c3f4d2b1cb8b0b07cc7))
- Comprehensive E2E test suite ([`85f96ea`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/85f96eaa0a4a997346821ba860acfc956e4a8c6a))
- Deep code audit fixes across scoring, deletion, PID, EWMA, PAL, bootstrap, guardrails ([`822e5ce`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/822e5ce4d01f8e21e44d2e3e5b7d86ebdeefbd0a), [`aeb873c`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/aeb873c5316329e80bfb7114f31abc62f9509957))

### Repository Initialization

- Repository scaffold and source modules ([`91a5e28`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/91a5e28f315d9869b37add11caeaa9ab27cd64f7))
- Core CLI commands and scanner subsystems ([`61332bc`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/61332bc4ba1a2edd8d3b2149b6c3c713bf091dc0))
- Merkle scan index ([`3bcd099`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/3bcd099c26d15956206b12ffd032f7fb933d6b48))
- VOI scan scheduler ([`d4da084`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/d4da08410c3bb038537ec3466b93d47d4a317b2d))
- Uninstall with safe cleanup modes ([`bf36edd`](https://github.com/Dicklesworthstone/storage_ballast_helper/commit/bf36eddf073a2d2fc869031796494c50097288fb))

---

## Statistics

| Metric | Value |
|--------|-------|
| Total commits | 904 (as of 2026-09-02) |
| Tags | 51 (v0.1.0 through v0.5.1) |
| GitHub Releases with assets | 28, each marked **[release]** above (`scripts/changelog_check.sh --all` audits this) |
| GitHub Releases without assets | 1 (v0.4.23) |
| Tags without GitHub Releases | 22 (v0.3.15, v0.3.16, v0.3.18, v0.3.19, v0.4.0, v0.4.1, v0.4.7, v0.4.9--v0.4.13, v0.4.15--v0.4.21, v0.4.26, v0.4.34, v0.4.35) |
| Development period | 2026-02-14 to present |
| Intermediate point releases (in-tree only) | v0.3.0 through v0.3.14; v0.4.31 |
| Skipped version numbers | v0.2.2--v0.2.7, v0.3.6, v0.3.9 |

[v0.3.16]: https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.3.15...v0.3.16
[v0.3.15]: https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.2.8...v0.3.15
[v0.2.8]: https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.2.1...v0.2.8
[v0.2.1]: https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.2.0...v0.2.1
[v0.2.0]: https://github.com/Dicklesworthstone/storage_ballast_helper/compare/v0.1.0...v0.2.0
[v0.1.0]: https://github.com/Dicklesworthstone/storage_ballast_helper/releases/tag/v0.1.0
