# monad-zk-email

Email enrolment and recovery for post-quantum smart accounts on Monad.

A DKIM-signed email from the account owner's address can enrol or recover the
account's hash-based (WOTS+C/XMSS) signing key. The email is a timelocked
authority that the current post-quantum key can veto, never the sole authority.

Verifiers come from [`monad-pq-zk`](https://github.com/bensprks/monad-pq-zk).

> **Status: early scaffold.** Not audited. Do not use with real funds.
