# CyberWatch

A desktop application that gathers cybersecurity news, vulnerabilities and threat
intelligence from sources in several countries. It runs on Windows 11 and Linux.

It only collects and links to information that is already public. It never generates
exploit code.

## Install

To run it from the source code you need Python 3.12 or newer. To get a program that does not
need Python, see [Build the program](#build-the-program).

**Windows (PowerShell)**

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

**Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Use

```text
python -m cyberwatch
```

The window opens with what is already stored and fetches every source in the background. You
can keep reading meanwhile. `cyberwatch-gui` opens it without a console.

| Key | Action |
|---|---|
| J, K | next and previous story |
| O | open the page in the browser |
| S | star |
| U | mark as unread |
| R | refresh |
| / or Ctrl+F | search |
| Ctrl+1, Ctrl+2 | stories, dashboard |
| Ctrl+Q | quit |

Each card shows its score. Hold the mouse over it to see what the score is made of. Several
sites reporting the same thing make one card: the others are under "Related items". Notes are
saved as you type.

### Find stories

Every word that you search for must appear. You can also write `"an exact phrase"`,
`cisco OR juniper`, `ransomware -hospital` (or `NOT hospital`), and group with parentheses.

Filters on the left can be combined: boxes of one section mean "any of these", and different
sections must all match. **Views** saves the current filters and search under a name.
Everything in the **Dashboard** can be clicked to see its stories.

### Next to the clock

Closing the window keeps CyberWatch running next to the clock, where it refreshes every hour.
Each source is fetched only as often as it allows. Click the icon to show or hide the window.
Right-click it to refresh, pause, see only what is critical, or quit. Opening CyberWatch
again shows the window that is already running. It never shows notifications.

**Settings** has the refresh interval, starting with the computer, deleting old items, your
watchlist, the proxy and the API keys. Quitting stops an update in progress, and the next one
continues from there.

To pin it to the Windows taskbar, open the [built program](#build-the-program), right-click its
taskbar button and choose "Pin to taskbar". Do it from the folder where the program will stay.
When it runs from the source code, the pinned button opens plain Python instead.

**The first run:** stories appear within a minute. Translation models, CVE details,
translations and summaries follow in the background and can take more than ten minutes, partly
because NVD limits how often it can be asked. Later updates only process what is new. A free
[NVD API key](https://nvd.nist.gov/developers/request-an-api-key) makes the lookups faster:
put it in Settings, or in the `NVD_API_KEY` environment variable.

### Command line

Everything is also available without the window:

```text
python -m cyberwatch fetch --dry-run       check every source, store nothing
python -m cyberwatch fetch                 fetch, store, enrich and score
python -m cyberwatch fetch --country BR    only one country (repeatable)
python -m cyberwatch fetch --source krebs  only one source (repeatable), even if disabled
python -m cyberwatch top                   the most critical stories
python -m cyberwatch top --days 1 --why    only the last 24 hours, with each score explained
python -m cyberwatch top --level critical  only one level (repeatable)
python -m cyberwatch show 1a2b3c4d         summary of an item (ids are in top and search)
python -m cyberwatch show 1a2b3c4d --full  the whole article in English, or --original
python -m cyberwatch cve CVE-2025-29927    everything known about a CVE
python -m cyberwatch watchlist add Cisco   raise the score of what matters to you
python -m cyberwatch search fortinet       search the stored items
python -m cyberwatch process               analyze and score the stored items again
python -m cyberwatch sources               list sources, and why some are disabled
```

In the fetch report, `ITEMS` is what was kept and `TOTAL` is what the source offered.
`NOT-MODIFIED` means that nothing has changed since the last fetch.

`--no-enrich` skips the CVE lookups.

## Translation, articles and summaries

French, German and Chinese items are translated into English **on your computer**. The
first update installs the translation models (about 290 MB, from the
[Argos Translate](https://github.com/argosopentech/argos-translate) project) and translates
everything; after that, only new items. No text is ever sent to a translation service or to
any other AI. Portuguese and English are left as they are.

German and French translate well. Chinese is understandable, but rough: use `--original` when
in doubt. CVE numbers are checked against the original text, because translation models
sometimes alter them. Jargon is corrected with `glossary.yaml`, which you can extend.

Articles are read in full when you open them, and in advance for the most important ones.
Sites that refuse robots are respected, and pages of exploit collections are never opened.
Summaries are sentences picked from the article, never invented ones.

`python -m cyberwatch models` lists the installed models; add `install` or `remove` to manage
them. `--no-texts` skips this whole step when fetching.

## How items are scored

Each item gets a score from 0 to 100 and a level: Critical from 75, High from 45, Medium
from 30, Low from 15, and Info below that. `top --why` lists what contributed:

| Factor | Where it comes from |
|---|---|
| Type and severity | what the text is about, and the highest CVSS score of its CVEs |
| Exploitation | CISA KEV, CISA's SSVC assessment in NVD, or the wording, in five languages |
| EPSS | the estimated probability of exploitation in the next 30 days |
| Public exploit | Metasploit, Exploit-DB, NVD references, GitHub |
| Official alert | a national CERT issued an alert rather than a routine advisory |
| Source trust, corroboration | the source, and how many different sites report the story |
| Watchlist | your own vendors, products and keywords |
| Age | scores decay after two days |

CVEs that are only mentioned in passing count less than those an item is about. GitHub
repositories are found automatically and nobody verifies them: they may be fake or malicious,
so they count little. Never run code from them outside an isolated lab.

### Change the rules

The rules are in [cyberwatch/config/](cyberwatch/config/): `scoring.yaml` (weights and
levels), `item_types.yaml` (the wording that identifies each type), `entities.yaml`
(vendors, actors, malware, sectors and so on) and `glossary.yaml` (translation). To change something, create a file with the
same name next to your personal `sources.yaml`, with only what differs:

```yaml
# scoring.yaml
levels:
  critical: 80
watchlist: 20
```

```yaml
# entities.yaml
vendor:
  My Company: [mycompany, "my-product"]
```

Run `python -m cyberwatch process --no-enrich` to apply it. A file with a mistake is reported
and ignored.

## Add or change sources

The **Sources** button shows how each source is doing. Untick one to stop fetching it. To add
one, give the address of a web site and press "Discover feed", or import an OPML file from
another reader. "Test" tries a source without storing anything.

Your changes are kept in your own `sources.yaml`, which you can also edit by hand. CyberWatch
rewrites that file when you use the window, so comments in it are lost; the previous version is
kept as `sources.yaml.bak`. Run `python -m cyberwatch sources` to see where your personal `sources.yaml` goes, and
create it there. An entry with an existing `id` changes only the fields you list:

```yaml
sources:
  - id: zataz
    enabled: false

  - id: my-blog
    name: My favourite blog
    url: https://example.org/feed.xml
    type: rss
    country: INTL
    language: en
    category: blog
    trust_level: 3
```

Every available field is described at the top of
[cyberwatch/config/sources.yaml](cyberwatch/config/sources.yaml). Test a new source with
`python -m cyberwatch fetch --dry-run --source my-blog`.

### Sites without a feed

A page with a list can be read with CSS selectors, only by editing `sources.yaml`:

```yaml
sources:
  - id: my-cert
    name: My CERT
    url: https://example.org/alerts/{year}
    type: html
    country: BR
    language: pt
    category: gov-cert
    trust_level: 4
    refresh_minutes: 180
    timezone: America/Sao_Paulo
    selectors:
      item: article.entry           # each element of the list
      title: "h2 a, .description"   # several matches are joined with ": "
      date: .date                   # optional, needs date_format
      date_format: "%d/%m/%Y"
```

The first link of each element is used, unless `link` selects another. Only pages that the
site's robots.txt allows are read. If the design of a page changes, the source is shown as
failing, and its selectors need a correction.

### Sites that cannot be read

Some sites keep programs out with challenges, signed requests or accounts. CyberWatch does not
work around that, so they are off: CNVD, CNNVD, FreeBuf, CISA's general advisories, CERT Santé
and IT World Canada. The Sources window gives the reason for each one. CNVD's main notices
arrive through CNCERT/CC, and CISA is partly covered by its other feeds.

## Safety of what is downloaded

Sites can be hacked, so nothing that arrives is trusted:

- **Only text is accepted.** Programs, archives, PDFs and any other binary content are refused
  from their first bytes, whatever the site calls them. Nothing over 30 MB is accepted.
- **Nothing that arrives is run or opened.** Stories are stored as text in the database. Scripts,
  images and attachments in the pages are never fetched.
- **Exploits are only linked.** Exploit pages are never read. Articles can still quote code, which
  is stored as text.
- **The translation models are the only files downloaded.** Each must match the SHA-256 written
  in the code, or it is deleted.
- **Connections stay protected.** All the included sources use HTTPS with checked certificates.
  A redirect to plain HTTP or into your own network is not followed.
- **Links ask first when they lead to a file** such as `.exe`, `.zip` or `.ps1`.

Links open in your normal browser. From there on, its protection and your antivirus apply, so
be careful with downloads from exploit and proof-of-concept pages.

## Files

| | Windows | Linux |
|---|---|---|
| Configuration | `%LOCALAPPDATA%\CyberWatch` | `~/.config/CyberWatch` |
| Database | `%LOCALAPPDATA%\CyberWatch` | `~/.local/share/CyberWatch` |
| Logs | `%LOCALAPPDATA%\CyberWatch\Logs` | `~/.local/state/CyberWatch/log` |

Set the `CYBERWATCH_HOME` environment variable to keep everything in one folder instead.

## Build the program

PyInstaller makes a folder that runs without Python. Each system builds its own version.

```text
pip install -e ".[package]"
powershell -ExecutionPolicy Bypass -File packaging\build.ps1     Windows
sh packaging/build.sh                                            Linux
```

**Windows.** The result is `dist\CyberWatch`, with `CyberWatch.exe` (the window) and
`cyberwatch-cli.exe` (the command line, with the same commands as `python -m cyberwatch`), and a
`.zip` of it. Move the folder where you want to keep it, such as `%LOCALAPPDATA%\Programs`, and
keep its contents together. If [Inno Setup 6](https://jrsoftware.org/isinfo.php) is installed,
the script also makes an installer with a Start menu entry. The program is not signed, so Windows
may warn about an unknown publisher on other computers.

**Linux.** The result is `dist/CyberWatch` and a `.tar.gz` of it. Extract it and run
`./install.sh` to add CyberWatch to the menu of the current user, or `./install.sh --remove` to
take it out. It needs the same or a newer glibc than the system it was built on.

Your stories and settings are kept outside the program, so updating or removing it does not
touch them.

## Test

```text
python -m pytest
```

The tests use saved responses and never access the network.

## Troubleshooting

- **A source reports `HTTP 403` or "got a web page instead of a feed".** The site is
  blocking automated clients. CyberWatch does not disguise itself to get around that.
- **A source reports "moved permanently".** Override its `url` with the new address.
- **A source reports "a file instead of text, refused for safety".** The site sent something that
  is not a feed. If it continues, the site may be broken or hacked: disable the source.
- **Every source fails.** Check your connection. The standard `HTTPS_PROXY` environment
  variable is honoured.
- **An enrichment step reports `ERROR`.** The previous data is kept and the step is tried
  again at the next fetch.
- **The window does not open on Linux.** Qt needs a few system libraries. On Debian and
  Ubuntu: `sudo apt install libegl1 libgl1 libxkbcommon0 libxcb-cursor0 libdbus-1-3`.
- **There is no icon next to the clock on Linux.** GNOME needs the AppIndicator extension.
  Without an icon, closing the window quits.
- **A key cannot be saved on Linux.** No credential store is running, such as GNOME Keyring or
  KWallet. Use the `NVD_API_KEY` and `GITHUB_TOKEN` environment variables instead.
- **Anything else.** See `cyberwatch.log` in the logs folder, or add `-v` before the
  command: `python -m cyberwatch -v fetch`.
