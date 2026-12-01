# npm Typosquatting Reference List (N-002)

`top_npm_packages.go` stores 1,000 representative npm package names in alphabetical order.
The old 61-entry list was not used as a retention constraint; the list was selected anew.
It is a fixed list compiled into the build. There is no runtime download, cache, or periodic refresh.
The refresh method for popular PyPI packages is unchanged.

## Selection Criteria and Sources

- Query and individual verification date: **2026-09-09 (UTC)**.
- We first selected 71 representative packages covering frontend, server, data, build, test, and CLI.
- We queried the [official npm search API](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md#get-v1search) with the 49 search terms below.
  Each request sent `text=<search term>`, `size=250`, `quality=0`, `popularity=1`, and `maintenance=0`
  to `https://registry.npmjs.org/-/v1/search`.
- From the 11,470 distinct packages in the search results, we removed names that overlap with the representative packages.
  We then selected the remaining 929 by descending `downloads.weekly` in the response, with ties broken by name in alphabetical order.
  If the same name appeared in several search results, we used the maximum observed weekly download count.
  The minimum observed weekly download count among these 929 was 17,979,702.
- If a representative package was not in the search results, we used
  `https://api.npmjs.org/downloads/point/last-week/<encoded package name>` as a reference for its download count.
  Whether a representative package is included does not depend on its download rank.
- This is a **representative list that refers to download counts within the search candidates**. It does not mean the top 1,000 of all npm downloads
  or an official popularity ranking. Search results and download counts vary with the time of the query.

The 71 representative packages:

```text
lodash react react-dom next vue nuxt svelte @sveltejs/kit
@angular/core @angular/cli solid-js astro preact jquery express fastify
koa hono @nestjs/core socket.io ws axios undici got
graphql @apollo/client @apollo/server @trpc/server prisma @prisma/client drizzle-orm mongoose
sequelize knex pg mysql2 redis ioredis typescript @types/node
webpack vite rollup esbuild @babel/core eslint prettier jest
vitest mocha chai @playwright/test cypress @testing-library/react commander yargs
inquirer chalk zx zod ajv joi rxjs date-fns
dayjs luxon winston pino @opentelemetry/api @aws-sdk/client-s3 firebase
```

The 49 search terms used to collect candidates:

```text
react vue angular svelte next server http express
fastify nest webpack babel rollup vite eslint typescript
types jest vitest test database sql redis graphql
cli terminal utility string array object stream file
json css html markdown date validation crypto logging
aws azure google opentelemetry lodash async promise node
npm
```

## Individual Verification Results

For all 1,000 final entries, we called
`GET https://registry.npmjs.org/<encoded package name>/latest` and confirmed HTTP 200,
an exact match of the response `name`, and a non-empty `version`.
For scoped packages, we URL-encoded the full `@scope/name` for the check.
We queried only public metadata, without installing or running any package.

- 634 regular packages, 366 scoped packages, 0 duplicates.
- In the latest versions we checked, 0 were marked `deprecated`, and 0 were security replacement versions (a `security` version or a
  `Security holding package` description). A security replacement version is excluded from selection when found.
- SHA-256 of the verified names joined one per line in alphabetical order as UTF-8/LF, including the final LF:
  `ddb50af7f79d98a77a5b1e2c7c278e9c5eea449e5d2dff0eac077f48a5d3b90f`.

## Detection Behavior and Manual Maintenance

If the Levenshtein edit distance is 1 to 2, the name is returned as a suspicious candidate. If it exactly matches an entry in the list, an empty result is returned.
Scoped packages are also compared by the full name including the scope. If several candidates have the same distance,
the name that comes first alphabetically is returned. The API and the result JSON format are unchanged.

Because the reference list is larger, typos that were not caught before may now be detected, and the returned candidate may change
when a closer name is added. An exact match with a new reference package is excluded from suspicious verdicts.
This list is a set of typosquatting comparison targets. It is not an allowlist that exempts a package from the verdicts of other risk signals.

When you change the list, update the individual registry checks and the selection basis and date,
and keep the total at 1,000, with no duplicates and in alphabetical order. Do not add an automatic refresh job.

Run verification in `npm/analysis/extractor` with `go vet ./...`, `go build ./...`, and `go test ./...`.
The tests check list integrity, an exact match for all 1,000 entries, new regular and scoped typos,
edit distance boundaries, tie-breaking, and full scope comparison, all without a network.
