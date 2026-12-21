# Manual checklist — Auth dialog (feature #11)

Covers the GUI leg of the credential types. The dict-shape + `_auth_mutations`
logic is unit-tested (`../test_credential.py`, `../test_auth_mutations.py`); here
we verify the dialog renders each type and that the live network legs for NTLM
and mTLS actually authenticate.

## Dialog rendering
1. Open the Auth dialog (per-host auth prompt or Settings ▸ Auth) → type
   dropdown lists all 9: none, Bearer, Basic, Form, API key, header, Cookie,
   **NTLM (Windows)**, **Client cert (mTLS)**.
2. Select each type in turn → the field rows change to exactly the fields for
   that type (Bearer=token; Basic=user/pass; API key=key+header; NTLM=domain/
   user/pass; mTLS=cert path/key path/key passphrase/CA bundle). Passphrase and
   password fields mask input.
3. Switch type A → type B → back to A → previously typed values for A are not
   lost to stray fields; no leftover widgets from B remain visible.
4. The live "raw request preview" updates to show the applied auth
   header/cookie as you type (where applicable).

## Existing types (regression — must still work)
5. Bearer / Basic / API-key / header / Cookie each apply to a replayed request
   exactly as before this feature (spot-check one header in the preview).
6. Form login still drives the browser login path (no Authorization header
   injected).
6a. **Auth Scan ON + Form creds (never-probe rule):** with Auth Scan on and a
    Form credential supplied, crawl a site with a login form → the submitted
    POST carries the USER's real username/password, NEVER the discovery probe
    values (`recon` / `ReconProbe!123`). (Pure field-selection is unit-tested in
    `../test_login_creds.py`; this verifies the live browser submit.)
6b. **Auth Scan ON + NO usable Form creds:** the genuine login form is SKIPPED
    entirely — no throwaway probe submit fires (log shows "probe values
    withheld"). With Auth Scan OFF, the discovery probe submit is unchanged.

## NTLM (needs an NTLM-protected test endpoint)
7. Enter domain+user+pass against an NTLM 401 endpoint → request completes
   authenticated (200, not 401) after the type-1/type-3 handshake.
8. Wrong password → stays 401, dialog surfaces the failure, no crash.

## mTLS (needs a client-cert-required endpoint)
9. Point cert path + key path at a valid client cert/key → request to the
   mTLS endpoint succeeds (handshake completes).
10. Encrypted key + correct passphrase → succeeds; wrong passphrase → clean
    error, no crash.
11. Optional CA bundle path honored for server-cert verification; blank CA =
    default behavior.
12. Non-existent cert/key path → clear error message, not a traceback.
