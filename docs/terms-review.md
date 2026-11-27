# Official terms review ? 2026-11-27

## Conclusion

This fork cannot be described as approved by Google or reliably compliant with consumer Antigravity terms. It is a third-party tool that stores and restores authentication state. Its lack of network access reduces credential exposure but does not create an exception to Google's rules. Do not rely on it as a terms-safe alternative to official account switching. This is a reading of published sources, not legal advice or a Google authorization.

## Published sources

- [Antigravity Additional Terms of Service](https://antigravity.google/terms), section 6: prohibits third-party software/tools/services used to access the service; potential consequences include suspension or termination of Antigravity and/or Gemini CLI accounts. Section 1 also incorporates Google's universal terms. The enterprise paragraph points to the applicable administrator-accepted agreement instead.
- [Official FAQ](https://antigravity.google/docs/faq), sections on third-party software and automated switching: repeats the third-party restriction and says automated account rotation is unsupported on consumer plans. Direct scripting and CI use of official headless CLI is distinguished from wrapping it in third-party agents.
- [Google Terms of Service](https://policies.google.com/terms), effective July 30, 2026 as served during review: requires compliance with service-specific terms and forbids abuse and bypassing protective measures. Country-specific contracts may differ; the fetched default was the US version.
- [Google-hosted forum response about two paid accounts](https://discuss.ai.google.dev/t/google-antigravity-using-two-separate-paid-google-ai-pro-accounts/190436/2), October 19, 2026: says two independently paid accounts can be switched manually through official sign-in, specifically excluding rotation scripts and third-party tools. This is forum guidance, not an amendment to the binding terms; it does not establish permission for this switcher or for two free accounts.

## Behavior-by-behavior assessment

| Behavior in this fork | Assessment |
|---|---|
| User authenticates in official Desktop/CLI | Uses the official authentication route. |
| Local encrypted capture of existing credentials, cookies and local storage | No published carve-out located that expressly permits third-party session capture/restoration. Encryption does not resolve that question. |
| User explicitly invokes a saved-session switch | Manual command initiation differs from quota-triggered rotation, but the third-party software still performs session switching. The FAQ and broad section 6 language make this a material compliance risk. |
| Launching/stopping official Desktop around a switch | No backend proxy or modified official executable is introduced. This does not exempt the combined workflow from the third-party restriction. |
| Saved refresh token restored; official app refreshes it | The switcher makes no OAuth/refresh request and cannot revive revoked credentials. Permission to reuse captured sessions is still not expressly established. |
| Two Google accounts | Multiple independently paid accounts and official manual login are discussed favorably in the forum source. That guidance explicitly excludes third-party tools. No conclusion about the user's subscription types is assumed. |
| Quota APIs, usage statistics, automatic rotation, independent OAuth, auto-updates | Removed. The tool does not poll quota, switch on exhaustion, or call Google APIs. |
| Installation/updater IDs | Captures official values only; does not mint synthetic device identities. |
| Backend access from another agent, model proxy or headless wrapper | Not implemented. Using this switcher must not be confused with permission to connect Antigravity credentials to such tools. |

## Practical recommendation

For the clearest published basis, switch through official sign-out/sign-in and keep use within your account's plan and applicable rules. Obtain explicit clarification from Google before relying on a third-party session-restoring tool. Merely launching the switcher yourself, paying for two accounts, or keeping it offline is insufficient evidence of permission. No accounts were switched, no authenticated requests were made, and no terms-enforcement behavior was tested during development.

## Separate CLI extension

The separate CLI option scopes the installed official CLI's internal force-file storage flag to its launcher and keeps Desktop and CLI auth stores independent. It introduces no quota calls, automatic rotation or unofficial refresh. This is technical isolation, not a policy exemption. [Google-hosted forum guidance on concurrent paid accounts](https://discuss.ai.google.dev/t/tos-clarification-parallel-antigravity-acp-sessions-across-multiple-paid-ai-pro-accounts-in-t3-code/200536/2) describes concurrent multiple consumer accounts on a single host as unsupported and potentially subject to automated suspension. That is forum guidance rather than an amendment to the binding terms, and it does not specifically authorize using different accounts in Desktop and CLI.
