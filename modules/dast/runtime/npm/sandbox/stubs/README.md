# Stand-ins for modules a package requires but does not declare

The sandbox image copies this directory to `/opt/dast-stubs` and sets `NODE_PATH` to it (`sandbox/Dockerfile`). Node searches
`NODE_PATH` only after the package's own `node_modules`, so a module the package really installed always wins.

* `axios`, `request`, `node-fetch`, `ws`: send through Node's `http`/`https` (`_client.js`), so the sinkhole records the destination.
* every other directory: `_proxy.js`, a stand-in that returns itself for any property or call.

Chosen from the modules the sandbox commonly cannot find in analysed samples
(`axios`, `request`, `node-fetch`, `ws`, `express`, `chalk`, `yaml`, `debug`, `fs-extra`, `ajv`,
`form-data`, `universal-analytics`). Re-pick the list from observed missing modules as needed.
Blockchain SDKs (`ethers`, `@ethersproject/*`, `@uniswap/*`) are left out on purpose: mostly legitimate packages.
