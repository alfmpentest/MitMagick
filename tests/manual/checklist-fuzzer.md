# Manual checklist — Fuzzer GUI wiring (feature #14)

Generators + processors are unit-tested (`../test_fuzz.py`). Here we verify the
Fuzzer dialog wires them to real requests.

1. Mark a fuzz position in a request, pick a **file** generator pointed at
   `../fixtures/wordlist.txt` → payload list = the file's lines with blanks and
   `#`-comments skipped (admin, login, backup, config, .env).
2. **number-range** generator (e.g. 1–5, zero-pad 3) → payloads 001..005.
3. **regex** generator (e.g. `(cat|dog)s`) → payloads cats, dogs.
4. Attach a **processor chain** (e.g. url-encode) to a generator → each payload
   is transformed before being sent (observe the raw request sent).
5. Multiple processors apply left→right.
6. Run the fuzz → one request per payload; results table shows status/size per
   payload; match/filter (fc/fs/mc/ms) narrows results.
7. A huge range is bounded by FUZZ_GEN_LIMIT (no runaway / OOM).
8. step=0 / empty charset / empty regex → dialog shows a clean validation
   error, no crash.
