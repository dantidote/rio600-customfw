# data/ — device-specific inputs (you supply these)

The stock firmware is **not** included in the repo (it is SONICblue firmware). Produce it
with the steps in [`../docs/EXTRACTING.md`](../docs/EXTRACTING.md) and place it here:

| file | required? | what it is | how to get it |
|---|---|---|---|
| `stock_v156.lok` | **yes** | stock firmware container, `0x4C000` bytes | PE resource of `Rio600Flash_156.exe` |
| `orig_key_blob.bin` | optional | 128-byte key blob (only for the `crypto.py` self-test) | `stock_v156.lok[0x10:0x90]` |
| `custom_v156.lok` | output | your built custom image | written by `tools/build_custom.py` |

`tools/build_custom.py` needs only `stock_v156.lok` — the cipher constants are baked into
`tools/crypto.py`, so **no NOR dump is required**.
