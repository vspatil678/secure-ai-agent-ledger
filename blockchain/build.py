import json
from pathlib import Path

import solcx

SOLC_VERSION = "0.8.24"
SOURCE = Path(__file__).with_name("contracts") / "AuditAnchor.sol"
OUTPUT = Path(__file__).with_name("artifacts") / "AuditAnchor.json"


def main() -> None:
    solcx.install_solc(SOLC_VERSION)  # downloads the compiler on first run
    compiled = solcx.compile_files(
        [str(SOURCE)],
        output_values=["abi", "bin"],
        solc_version=SOLC_VERSION,
        evm_version="paris",
        optimize=True,
        optimize_runs=200,
    )
    _, contract = next(iter(compiled.items()))
    OUTPUT.parent.mkdir(exist_ok=True)
    OUTPUT.write_text(
        json.dumps({"abi": contract["abi"], "bytecode": "0x" + contract["bin"]}, indent=2),
        encoding="utf-8",
    )
    print(f"Compiled to {OUTPUT}")


if __name__ == "__main__":
    main()