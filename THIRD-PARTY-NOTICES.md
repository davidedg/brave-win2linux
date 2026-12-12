# Third-party notices

This project includes or adapts work from the sources below.

## rviach/chrome-offline-to-brave

The offline key-derivation path (`brave_migrate/core/winkey_offline.py`) is adapted from
[rviach/chrome-offline-to-brave](https://github.com/rviach/chrome-offline-to-brave),
licensed under the MIT License:

```
MIT License

Copyright (c) 2026 chrome-offline-to-brave contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Public research

The handling of the Chrome 137+ key-storage-provider path (flag `0x03`) — the entropy and
XOR constants in `brave_migrate/core/winkey_offline.py` — is based on public research:

- SpecterOps (2025), on Chrome's App-Bound Encryption and the elevation service.
- aabston (2026), on the Chrome 137+ KSP changes.

These are algorithm constants documented in public write-ups, not secrets.
