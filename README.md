# envcheck

Audit dotenv text for the shapes that leak secrets or ship permissive
defaults: committed provider keys, credential-bearing URLs, `DEBUG` left
on, default passwords, unquoted `$` expansions, allow-all network
defaults, shell `export` prefixes, and self-declared examples.

## Run

Node 20+, no dependencies:

```sh
node bin/envcheck.js check <file>
node bin/envcheck.js check <file> --json --fail-on-high
node bin/envcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| E001 | high | AWS / GitHub / Slack / private-key material in a value |
| E002 | high | `scheme://user:pass@host` database URL |
| E003 | high | `DEBUG=true/1/yes/on` |
| E004 | medium | `*_PASSWORD / *_SECRET / *_TOKEN` set to password123-class defaults |
| E005 | medium | unquoted value containing `$` or backtick |
| E006 | medium | allow-all CORS / hosts default |
| E007 | low | `export FOO=` shell prefix in a dotenv file |
| E008 | low | file declares itself an example |

A `#` or `//` comment, or `envcheck:ignore`, exempts line-scoped rules;
placeholder-shaped values (`changeme`, `<key>`, `xxxx`) exempt secret rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/envcheck.js check examples/sloppy.env
score=86 high=1 medium=0 low=2 pass=false
```

## Tests

```sh
npm test
```

15 tests cover each rule's firing and non-firing case (plain configs stay
silent, commented lines stay silent, placeholders stay silent),
multi-finding aggregation, scoring and formatting.

## Limits

- Reads text with line-scoped regexes — no value is exported, no
  connection is opened, no key is validated over the network.
- Cannot know what a secret manager, gateway, or hardened loader already
  redacts upstream.
- A clean report means no obvious dotenv hazard, not "safe to commit".

## License

MIT
