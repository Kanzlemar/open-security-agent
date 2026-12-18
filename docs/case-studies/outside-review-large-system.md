# Outside review · large private system

In December 2026 an engineer outside the project ran version 0.17.0 on his company's system, in an isolated environment, and reported what he found. The system is private, so this page gives aggregate numbers and root causes only: no names, paths or code. Each root cause is pinned by a regression test in `tests/test_library_awareness.py`.

## What he reported

| | Reported |
| --- | --- |
| Size | More than 5,000 files in the front end and more than 5,000 in the API |
| Alerts | 439, none critical, 377 high |
| One pattern | 373 of the 377 high alerts were "possible NoSQL injection" |
| His verdict on the 373 | All false: the analyzer read every `.where()` call as a document-database query without checking which library the application uses |
| Size limit | The code analyzers stopped at 3,000 files, so he ran the tool in blocks to cover the system |
| Local database | A fixed password for a development-only database container was reported like a deployed one. He considered the finding correct and its weight wrong for that context |

The other alert groups were still under his review when this page was written. They are not counted here.

## Root causes and what changed

| Review issue | Cause | Change in 0.18.0 | Test |
| --- | --- | --- | --- |
| 373 false high NoSQL findings | The JavaScript sink list matched any `.where(` call and treated any request value passed to it as injection. In a SQL query builder (Knex, TypeORM, Sequelize, Kysely) that value is a bound parameter | Sinks are judged by the library the project uses. The data libraries are read from manifests and imports (`libraries`). A document-database query is reported only for MongoDB's `$where` or a raw request object where a document database is in use. A query-builder condition is reported, as SQL injection, only when SQL text is built from request data | `QueryBuilderWhereTest` |
| Python `text.find(x)` reported as a NoSQL query | `find` is also the string search | A text receiver is a string search. A filter passed to `find_one` and similar is a document query only where a document database is in use | `test_python_find_on_text_is_a_string_search` |
| Nothing said which library the system uses | The analyzers did not look | `assess` records the data libraries under `stack` and counts under `not_applicable` every call it matched and did not report, with the reason. The owner can declare a library the scan cannot see (`--libraries`, `.osa.toml`) | `LibraryEvidenceTest`, `ReportsShowTheContextTest` |
| The run stopped at 3,000 files | `route-audit`, `taint-slice` and `discover` had a fixed 3,000-file limit that refused a larger value; `crypto-inventory` stopped at 5,000; `assess` could not raise either | One shared limit: 50,000 source files by default, up to 1,000,000 with `--max-files` or `assess --max-source-files`. A run that stops says how many files it left unread and which value reads them | `LargeProjectLimitsTest` |
| Caps that cut results without saying so | `taint-slice` kept the first 500 findings and `route-audit` the first 400 and 2,000 routes, with no entry in `limits_reached`. `crypto-inventory` aborted the whole inventory past 4,000 candidates | Every cap that drops a result marks the run incomplete and names itself (`findings>2000`, `candidate-rows>50000`). All routes are analyzed; only the listing is cut | `test_finding_cap_is_declared_not_silent`, `test_every_route_is_analyzed_when_the_listing_is_cut`, `test_many_crypto_candidates_do_not_abort_the_inventory` |
| Developer-only database password rated like production | The Compose analyzer had no notion of where a file runs | Secret and port findings carry a context. A file the owner declares as local development, or whose name says so (`docker-compose.dev.yml`, `compose.override.yml`, `.devcontainer/`), keeps them at low with the reason. A file that only starts stock backing services is marked for the owner to confirm, at full severity. Nothing is dropped | `ComposeContextTest` |

## The same two problems on public code

The reviewer's system is private, so both problems were reproduced on public repositories, each cloned with `git clone --depth 1` and read as data. Nothing was built or run.

| Target | 0.17.0 | 0.18.0 |
| --- | --- | --- |
| [directus/directus](https://github.com/directus/directus) `0eb92cb17d28` (Knex, SQL only), `taint-slice` | 31 findings, 19 of them high "NoSQL injection": service calls such as `deleteMany(req.body)` in a codebase with no document database | 12 findings. The 19 are listed under `not_applicable` with the reason "no document-db library in this package (it uses knex, mysql2, oracledb, pg)". The other 12 are unchanged |
| [n8n-io/n8n](https://github.com/n8n-io/n8n) `1ce66524a8e6` (TypeORM fork, 30,733 JS/TS/Vue files), `taint-slice` | Stopped after 3,000 files and left 12,491 unread. Incomplete | Read all 15,490 analyzable files in 27 seconds. Complete, with no SQL or NoSQL finding |
| n8n, full `assess` | Not possible in one run | Complete in 4 minutes 25 seconds on two cores, 205 MB peak: 21,973 files in discovery, 35,849 in the file manifest |
| [juice-shop/juice-shop](https://github.com/juice-shop/juice-shop) `e8f71c9cd6d9`, `taint-slice` | 11 findings | The same 11, including both `$where` injections |

The other findings on these targets were not classified for this page. The table shows what changed between the two versions, not how many of the remaining findings are real.

## What this does not show

The changes were verified on synthetic reproductions of each root cause, on the public repositories above and on an 11,000-file synthetic repository, which the full `assess` read completely in under two minutes. They were not re-run on the reviewer's system, so the precision of 0.18.0 there is unmeasured. A static reader still cannot know which Compose file deploys or which in-house wrapper sits on top of a database driver; both now have a place where the owner states it.
