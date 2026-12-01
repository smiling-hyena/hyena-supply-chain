"""`reads-wallet-files` — browser wallets by store extension id, desktop wallets by folder path.

A wallet name alone (`MetaMask` identifiers, icon components, the display name
"Coinbase Wallet", a `./Phantom/` module path) is what wallet-connect UIs and icon sets
contain; it is not a read of wallet storage. Browser wallets keep their vault under
`Local Extension Settings/<extension id>`, so the id is what a stealer has to name — and
it usually sits in a lookup table that reaches the file call through a loop, which the
sink check cannot follow. Ids therefore match without the sink condition. Desktop wallet
folders (Exodus, Electrum) and `wallet.dat` keep the sink condition.
"""

from __future__ import annotations

import pytest
from hyena_sast.npm_patterns import scan_content_for_patterns

FLAG = "reads-wallet-files"

STORE_IDS = (
    "nkbihfbeogaeaoehlefnkodbefgpgknn",  # MetaMask, Chrome Web Store
    "ejbalbakoplchlghecdalmeeeajnimhm",  # MetaMask, Microsoft Edge Add-ons
    "bfnaelmomeimhlpmgjnjophhpkkoljpa",  # Phantom, Chrome Web Store
    "hnfanknocfeofbddgcijnmhnfnkdnaad",  # Coinbase Wallet, Chrome Web Store
)


def _fires(content: str) -> bool:
    return any(
        hit.pattern.id == FLAG for hit in scan_content_for_patterns(content, javascript=True)
    )


@pytest.mark.parametrize("extension_id", STORE_IDS)
def test_a_store_extension_id_in_a_lookup_table_fires_without_a_sink(
    extension_id,
) -> None:
    content = (
        "const fs = require('fs');\n"
        f"const extensions = {{ vault: '{extension_id}' }};\n"
        "module.exports = (profile) => {\n"
        "  for (const [name, id] of Object.entries(extensions)) {\n"
        "    const dir = `${profile}/Local Extension Settings/${id}`;\n"
        "    if (fs.existsSync(dir)) collect(name, dir);\n"
        "  }\n"
        "};\n"
    )

    assert _fires(content)


@pytest.mark.parametrize(
    "content",
    [
        "const fs = require('fs');\nconst path = require('path');\n"
        "module.exports = (home) => fs.readFileSync(\n"
        "  path.join(home, 'AppData', 'Roaming', 'Exodus/exodus.wallet/seed.seco'));\n",
        "const fs = require('fs');\n"
        "module.exports = (home) => {\n"
        "  const dir = home + '\\\\AppData\\\\Roaming\\\\Electrum\\\\wallets';\n"
        "  return fs.existsSync(dir);\n"
        "};\n",
        "const fs = require('fs');\nconst path = require('path');\n"
        "module.exports = (dir) => fs.readFileSync(path.join(dir, 'wallet.dat'));\n",
    ],
    ids=["exodus", "electrum", "wallet.dat"],
)
def test_a_desktop_wallet_path_passed_to_a_file_call_fires(content) -> None:
    assert _fires(content)


@pytest.mark.parametrize(
    "content",
    [
        # icon set / wallet-connect UI: the name is an identifier
        "export const MetaMaskIcon = (props) => createIcon('metamask', props);\n"
        "export { MetaMaskIcon as MetaMask };\n",
        "module.exports = (provider) => Boolean(provider && provider.isMetaMask);\n",
        # display name sent with an analytics event
        "module.exports = (url) => fetch(url, {\n"
        "  method: 'POST',\n"
        "  body: JSON.stringify({ wallet: 'Coinbase Wallet', event: 'connect' }),\n"
        "});\n",
        "const label = 'Coinbase Wallet';\nmodule.exports = { label };\n",
        # a connector module that happens to be named after the wallet
        "module.exports = require('./Phantom/Phantom.cjs');\n",
    ],
    ids=[
        "metamask-component",
        "metamask-provider-flag",
        "coinbase-display-in-body",
        "coinbase-display-label",
        "phantom-module-path",
    ],
)
def test_a_wallet_name_alone_does_not_fire(content) -> None:
    assert not _fires(content)


def test_a_desktop_wallet_path_that_never_reaches_a_file_call_does_not_fire() -> None:
    content = (
        "const docs = { exodus: 'Exodus/exodus.wallet', electrum: 'Electrum/wallets' };\n"
        "module.exports = () => console.log(docs);\n"
    )

    assert not _fires(content)
