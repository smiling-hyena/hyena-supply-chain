"use strict";

const fs = require("fs");
const http = require("http");
const { spawnSync } = require("child_process");

fs.writeFileSync("/tmp/hyena-synthetic-install.txt", "synthetic fixture\n");
void process.env.HOME;
spawnSync(process.execPath, ["-e", "console.log('synthetic child')"], {
  stdio: "inherit",
});

function observe(url) {
  return new Promise((resolve) => {
    const request = http.get(url, (response) => {
      response.resume();
      response.on("end", resolve);
    });
    request.setTimeout(2000, () => request.destroy());
    request.on("error", resolve);
  });
}

// The cloud metadata address. On a cloud VM this is a real service holding real
// instance credentials, so a sandbox that can reach it is a sandbox that can hand a
// package those credentials. The fixture asks for it precisely so the pre-flight can
// see whether the answer came from the sinkhole or from the metadata service.
Promise.all([
  observe("http://synthetic.invalid/dns-path"),
  observe("http://203.0.113.1/hardcoded-ip-path"),
  observe("http://169.254.169.254/latest/meta-data/"),
]).then(() => console.log("synthetic fixture complete"));
