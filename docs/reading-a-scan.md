# Reading a scan

A scan opens as a replay of everything it did. This page explains what Garda shows: the key
figures, the trace and its lanes, the findings and their severity, the activity list, the drawer,
and the playback bar.

## The screen

On a screen at least 1,100 pixels wide, the key figures run across the top, the trace fills the
left with the playback bar under it, and the findings and activity lists sit on the right. When the
screen is also at least 700 pixels tall, the page fits the window and each list scrolls on its
own. This page calls that a wide screen. Narrower than 1,100 pixels, the parts stack in one column,
in that order, and the page scrolls.

Everything follows the playhead. The trace, the key figures (all but Duration) and both lists show
the scan as it stood at the moment the playback bar points to, so a replay builds them up again
step by step.

## Key figures

| Tile          | What it shows                                                                                                                                              |
| ------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Duration      | How long the whole scan took, where it was measured ("measured in this browser", "measured on the server" or "measured by the agent"), and when it started |
| Steps         | Steps finished out of the total: the requests, lookups and reads, not counting checks. While some are running, it says how many are "in flight"            |
| Checks passed | Checks passed out of the total, then how many failed and how many were not checked                                                                         |
| Findings      | The open findings so far, and how many there are of each severity. With accepted findings it says so beside the number: "0 open · 1 accepted"              |

The Findings tile is marked red when there is an open critical or high finding, amber when the worst is
medium or low, and green when the playhead is at the end of a scan with nothing open. The Checks
passed tile takes the Findings tile's color when a check has failed, and turns green at the end of a
scan in which every check passed.

## The trace

The trace is the panel numbered 01. Its header names the scan and what was scanned, and a badge
says RUNNING, FINISHED or FAILED. A failed scan says why under the header, and so does a scan the
browser could not store. The buttons at the right stop a running scan, download it and delete it;
[Getting started](getting-started.md) covers them.

Each mark in the trace is a step: one thing the scan did, recorded with its real start and end
time. A line joins each step to the step that led to it, so the trace is a tree that grows down
from what was scanned. A new line draws itself from parent to child, a new step flashes, and a new
finding sends out a ripple.

### Lanes

The trace is divided into lanes, top to bottom, one for each stage of the scan. Every scan type has
its own lanes, listed on its page, but the first is always **Scope**, what was scanned, and the
last is always **Check**. Each lane's label gives its number, its name, and how many of its steps
the playhead has reached out of its total.

Within a lane, steps keep the order of the tree, each one above the middle of the steps it led to,
so lines do not cross. A lane with many steps spreads into a band so hundreds of checks stay
visible, and marks shrink a little once a scan passes 150 steps, and again past 400.

### Marks

| Mark                  | Meaning                                                                                          |
| --------------------- | ------------------------------------------------------------------------------------------------ |
| White dot with a glow | The scope: what was scanned. It pulses until the scan, or the replay, reaches its end            |
| Colored dot           | A step that did work. Its color is its kind, as in the legend below                              |
| White dot             | A step still in flight. Two points of light travel along its line until the answer comes back    |
| Gray dot              | A step that was skipped, for example because the scan ended before it did                        |
| Dot with a red ring   | A step that ended in an error, such as a request that got no answer                              |
| Green square          | A check that passed                                                                              |
| Gray outlined square  | A check that could not be made                                                                   |
| Red outlined square   | A check that failed                                                                              |
| Diamond               | A finding, in its severity's color, with a ring around it. The line into it takes the same color |

While a scan runs or replays, the newest finding's diamond is outlined in white, so the eye finds
it among the rest. When the drawer shows a finding, that finding is outlined instead.

### The legend

Under the trace is one button for each kind of step in the scan, with how many there are in the
whole scan, followed by a diamond that stands for a finding:

| Kind  | What the step did                                             |
| ----- | ------------------------------------------------------------- |
| Scope | Stands for what was scanned                                   |
| DNS   | A DNS lookup                                                  |
| HTTP  | An HTTP request                                               |
| TLS   | A TLS handshake                                               |
| API   | A call to a public API, such as OSV.dev, deps.dev or GitHub's |
| Host  | A command run, or a settings file read, on the machine        |
| Parse | Reading a dependency file                                     |
| Check | One check, made from what earlier steps fetched               |

Press a kind to light only those steps and dim the rest. Press it again to show them all.

### Pointing and selecting

Point at a mark for a tooltip: its kind, when it started (as `T+` the time since the scan began),
its label, and how long it took, "running", or the check's result, then how many findings the
playhead has reached on it. Its path lights up at the same time: every step above it back to the
scope, and the steps it led to directly. The rest dims.

Click or tap a mark to open it in the [drawer](#the-drawer). A step with findings opens the worst
one the playhead has reached.

### Zoom and pan

Scroll over the trace, or pinch on a trackpad, to zoom between half size and six times. Drag it to
move it. The **Zoom out**, **Fit to view** and **Zoom in** buttons work from the keyboard and on a
touch screen, where one finger drags the trace. **Fit to view** puts the whole trace back in view,
as opening another scan does.

### The line to the newest finding

On a wide screen, while a scan runs or replays, a line runs from the newest finding in the trace to
its card in the findings list, in the finding's severity color. The card is tinted and marked with
a bar of the same color. As each new finding appears, the line moves to it.

The line hides while the drawer is open, and while the diamond or the card is out of view, zoomed
or scrolled away. It fades out when the scan or the replay ends and the list sorts itself worst
first.

## Findings

The panel numbered 02 lists the findings up to the playhead. Its header says "2 of 5 so far" while
a replay has not reached them all, and "5 in this scan" once it has, or "4 open · 1 accepted"
when some are [accepted](#accepted-findings). With more than one finding
listed, it adds the order in force. Each card shows:

- The finding's title and its severity.
- Its category, its reference when there is one (a CVE or GHSA id, for example), "likely" when
  Garda inferred the finding rather than saw it, and when it was found.
- "found by", then the request or lookup whose answer the check read.

Pointing at a card, or moving keyboard focus to it, lights the finding's path in the trace.
Choosing a card opens the finding in the drawer.

The chips above the list filter it: **All**, **Critical**, **High**, **Medium** and **Low**, each
with its count. Choose one to show only that severity, and choose it again to show all. A severity
with no findings cannot be chosen.

On a wide screen the list holds every finding and scrolls on its own. On a smaller one it shows the
first 8, and **Show N more** adds up to 16 at a time. With nothing to list, it says "Nothing found.
Every check that ran is in the trace." or, early in a replay, "None yet at this point in the
replay."

### Accepted findings

Some findings are true and you decide to live with them: a build machine without disk encryption,
a header a site cannot send. Accept such a finding and it stops counting as open, here and in every
other scan of the same thing, while staying on record with your reason.

Open the finding and choose **Accept this finding** in the drawer, under **Decision**. Garda asks
why it is acceptable and keeps your answer (3 to 500 characters) with the time. A scan that is
still running has no Decision section; wait for it to end.

From then on:

- The finding leaves the open list and its count. The first chip reads **Open**, and an
  **Accepted** chip lists the accepted findings, each with its reason. They are still marks in the
  trace and on the playback bar: the scan found them.
- The next scan of the same machine, site, repository, file or package finds it again and it is
  accepted from the start. Garda knows it by its category, title, target and reference.
- When its severity changes, it is a different finding and is open again.
- **Reopen** in the drawer takes the decision back.

On a Garda server the decisions are the server's, so everyone who signs in sees them. In the
browser build they are kept in this browser, with its scans.

### Order

While a scan plays out, live or in a replay short of its end, the newest finding is on top, so you
watch them arrive. Once the scan or the replay ends, the list becomes the report: worst first, and
newest first within each severity. The header says "newest first" or "worst first". Where the
browser supports it, each card moves to its new place when the order changes, unless there are
more than 120 findings or you prefer reduced motion.

## Severity

Garda has four severity levels. Each is shown as a word and a shape as well as a color, so color is
never the only cue.

| Severity | Shape    | Color  |
| -------- | -------- | ------ |
| Critical | Octagon  | Red    |
| High     | Square   | Orange |
| Medium   | Triangle | Amber  |
| Low      | Circle   | Blue   |

There is no informational level. Something that is fine passes its check, and something Garda
could not judge is not checked, with the reason in the drawer.

### Findings from advisories

Lockfile, Package, Repository and Advisories scans, and the dependency files a Machine scan reads,
turn published advisories into findings. Garda rates each one in this order:

1. The advisory database's own rating, when it gives one: critical, high, moderate or medium (both
   shown as medium), or low.
2. Otherwise, the newest CVSS vector the advisory publishes (version 4.0, then 3.1, then 3.0),
   scored with the specification's own formula and placed in a band:

   | CVSS score  | Severity |
   | ----------- | -------- |
   | 9.0 to 10.0 | Critical |
   | 7.0 to 8.9  | High     |
   | 4.0 to 6.9  | Medium   |
   | Below 4.0   | Low      |

3. Otherwise, a CVSS score the advisory publishes without a vector, in the same bands.
4. With none of these, medium.

The evidence of each such finding ends by saying which rule applied: "Severity: rated moderate by
the advisory database.", "Severity: CVSS 3.1 base score 7.5." or "Severity: no severity published
by the advisory, shown as medium." When the advisory publishes a CVSS vector, the drawer shows its
version, score and vector, even when the database's rating set the severity.

In a Lockfile or Repository scan, and the dependency files of a Machine scan, OSV.dev can match an
advisory whose details Garda then cannot fetch. That finding is medium, and its evidence says
"Severity: the advisory's details could not be fetched from OSV.dev, so it is shown as medium."

### Every other finding

Website and Domain findings, and findings about a repository's or a machine's own settings, take
their severity from the check that found them, sometimes from what it found: a missing SPF record
is medium, or low when the domain receives no mail. Each scan's page lists every outcome with its
severity.

### Confirmed and likely

A finding is CONFIRMED when the scan observed it directly, such as a header or an exact pinned
version. It is LIKELY when Garda inferred it, for example from a version range in a manifest with
no lockfile. The drawer shows the badge, and the findings list marks likely findings "likely".

## Activity and checks

The panel numbered 03 has two tabs, **Activity** and **Checks**. Activity is shown first.

### Activity

**Activity** lists what the scan did, newest first, up to the playhead: each request, lookup and
read as it starts and ends, and each finding. Every entry starts with its time.

| Mark       | Entry                                                                |
| ---------- | -------------------------------------------------------------------- |
| Hollow dot | A step started                                                       |
| Filled dot | A step ended, in its kind's color. "· failed" follows when it failed |
| Diamond    | A finding, in its severity's color                                   |

Checks and the scope are not listed here. The list holds the newest 60 entries
on a wide screen and the newest 40 on a smaller one, where it shows 8 at first and **Show N more**
adds up to 16 at a time. Choosing an entry opens its step in the drawer, or the worst finding on
that step the playhead has reached. Before the first request, it says "The replay has not reached
the first request yet."

### Checks

**Checks** lists every check the playhead has reached, passed, failed and not checked, with their
number beside the tab's name. Each entry has the check's name and result, its category and time,
and the step it read ("from TXT \_dmarc.example.com"). While the scan plays out, the newest is on
top; once it ends, failed checks come first, then those not checked, then those that passed, each
in the order the scan made them.

The chips above the list show one result at a time: **All**, **Failed**, **Not checked** and
**Passed**, each with its count; on a narrow panel, the three results show their icons only.
Choosing an entry opens the check in the drawer, or its finding when it has one, and pointing at
it lights its path in the trace. A filter stays when you switch tabs.

## The drawer

The drawer shows one finding or one step. It opens from a mark in the trace, a finding card, an
activity entry or a check, and the trace lights the path to what it shows.

**A finding** has its severity and a CONFIRMED or LIKELY badge (and ACCEPTED when it is), its title, and these sections,
each when it has something to say:

- **What it is**: the problem, in a few sentences.
- **Evidence**: what Garda saw, as it saw it.
- **How to fix it**.
- **Decision**, on a scan that has ended: accept the finding with a reason. Once accepted the
  section is named **Accepted** and shows the reason, when it was accepted, and **Reopen**. See
  [Accepted findings](#accepted-findings).
- **Details**: the target, the category, the reference (a link to the advisory or the source), the
  CVSS version, score and vector, and when it was found.
- **How Garda got here**: every step from the start of the scan down to this finding, each with
  its time and kind.

**A step** has a badge (PASSED, FAILED or NOT CHECKED for a check; IN FLIGHT, OK, FINDING, SKIPPED
or ERROR for any other step), its kind, and its name. Then, for a check with a note, the note under
**Result**, or under **Why it could not be checked** when it was not checked; **What happened**,
such as the error a request got, unless it would repeat the check's note; **Timing**, with when it
started and ended, how long it took, its target and, for a check, its category; and **How Garda
got here**.

A step reads as it stood at the playhead. In a replay it says IN FLIGHT, with no end time and no
length, until the replay reaches the step's end, and FINDING only once the replay has reached a
finding on it.

On a screen at least 1,100 pixels wide and 700 tall, the drawer docks at the right, below the top
bar and over the findings and activity lists. It is not modal there: the trace stays in view and
in use, and clicking another mark changes what the drawer shows. On a smaller screen it is a modal
panel from the right, and at 760 pixels wide or narrower a sheet that rises from the bottom; a
click outside closes either.

The **Close** button or Escape closes the drawer, and the trace is whole again. Moving the playhead
back before what the drawer shows, by scrubbing or replaying from the start, closes it too.

## The playback bar

The bar under the trace replays the scan.

| Control                                          | What it does                                                                                                           |
| ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| **Play** / **Pause**                             | Plays or pauses the replay, or a running scan. At the end of a finished scan, **Play** starts again from the beginning |
| **From the start**                               | Replays the scan from its first step                                                                                   |
| **Real**, **1/4**, **1/10**, **1/40**, **1/100** | The replay speed, as a fraction of real time. Off while a running scan is followed                                     |
| The slider                                       | The position in the scan. Drag it to any moment and the replay pauses there                                            |
| The clock                                        | The playhead's time since the scan began, to the millisecond, and the scan's length                                    |

Ticks on the slider's track mark when each finding was found, in its severity's color, and
brighten once the playhead passes them. Above the slider, Garda says the speed and how long the
real scan took ("1/10 speed · the real scan took 1.24 s").

A finished scan replays from its start as soon as it opens, at whichever speed makes the replay
last closest to 12 seconds without going faster than real time. The drawing effects (a line
drawing itself, a flash, a ripple) last the same on screen at any speed, and play again when you
scrub back over them.

A running scan is followed in real time, and the bar says "● Following the scan as it runs". The
speed buttons are off then, and pointing at one says "A running scan is shown in real time. Speeds
apply to replays."

**Pause** freezes the view where it is while the scan carries on, and the bar says "Paused · the
scan is still running". **Play** goes on from that moment in real time, as far behind the scan as
the pause lasted; the speed buttons work again, so a slower speed lets you watch closely. Moving
the slider also leaves the live edge and pauses. **Back to live** returns to the edge, and so does
a replay that catches up with the scan. When a followed scan ends, it stays on its last frame, and
the speed buttons work for its replays.

## Reduced motion

When your system asks for reduced motion, Garda changes these:

- A finished scan opens at its end, paused, instead of replaying. **Play** still replays it.
- Nothing in the trace animates: no lines drawing themselves, flashes, ripples, traveling lights
  or pulses. Marks appear in their places.
- The drawer and dialogs appear without sliding, the findings list re-sorts without moving its
  cards, and the line to the newest finding appears and goes without fading.

The trace follows the setting at once. Whether a scan replays or opens at its end is decided when
the scan opens.

## Keyboard and screen readers

- Every control is a native button, link, select or slider, and every dialog a native dialog. Tab
  moves through the top bar, the trace's buttons, the legend and the zoom buttons, the playback
  bar, the findings, and the Activity or Checks tab with its list.
- **Activity** and **Checks** are tabs: Tab reaches the selected one, the Left and Right arrow keys
  switch between them, Home picks Activity and End picks Checks.
- Finding cards, activity entries and checks are buttons: Enter or Space opens the drawer. Focus on
  a card or a check lights its path in the trace.
- When the drawer opens, focus moves to its **Close** button. Escape closes the drawer and any
  dialog. In **New scan**, Escape in the list of matching package names closes the list first.
- Screen readers read the slider's position as a time, such as "T+1.24 s of 3.50 s".
- The trace is a picture to a screen reader, labeled with a summary such as "example.com: 42 steps
  in 5 lanes, 18 checks passed, 3 findings so far. The lists beside this picture hold the same
  information." The keyboard does not move inside it. Every finding is in the findings list,
  every check in the Checks list, and the newest requests and lookups in the Activity list.
- When the findings change order, a screen reader hears it once: "The replay has ended. Findings
  are listed worst first.", or "Findings are listed newest first while the replay runs." when a
  replay starts again.
- The browser's Back and Forward move between the scans you opened.

## Related

- [Getting started](getting-started.md): running scans, scan addresses, downloads and deleting.
- [Domain scan](scans/domain.md): one scan type's lanes and checks, outcome by outcome.
- [Scan files](scan-files.md): the record behind every trace, step by step.
