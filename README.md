# editora-http

The `.http` file engine shared by [Editora](https://editora-project.dev) and Arana. It was extracted
from Editora's `com.editora.http` package at Editora commit `f82724a66`.

- **Parsing** (`HttpFile`) and line-level layout for tools that rewrite requests (`HttpLayout`)
- **Variables:** environments (`http-client.env.json`, `http-client.private.env.json`, `$shared`),
  file `@vars`, dynamic variables, `$env`/`$dotenv` secrets and response references
- **Running** (`HttpClientService`): redirects, cookies, digest auth, multipart, body files,
  `>>`/`>>!` response files
- **GraphQL** (`GraphQl`): a JetBrains `GRAPHQL <url>` request is sent as a JSON `POST` of its query and the
  variables object written after it (a blank line, then `{…}`). Queries and mutations only; a subscription, and
  `WEBSOCKET` and `GRPC` requests, are refused
- **OAuth 2.0** (`OAuth2`): an environment's `"Security": {"Auth": {"<id>": {…}}}`, the JetBrains form, and
  `{{$auth.token("<id>")}}` / `{{$auth.idToken("<id>")}}` in a request. Authorization Code (with PKCE), Implicit,
  Client Credentials, Password, Device Authorization and Mock. The browser flows open the user's browser through
  the host's `OAuth2.Agent` and return to a loopback Redirect URL (`OAuthLoopback`). Tokens stay in memory for the
  process, are refreshed when they expire, and are masked like secrets
- **Import** (`ApiImport`): an OpenAPI 3.x or Swagger 2.0 document (JSON or YAML) or a Postman collection or
  environment as `.http` files and env files: a file per tag or folder, `{{variables}}` for servers, path and query
  parameters, example bodies built from the schemas, and auth as headers or an OAuth 2.0 configuration
- **Network** (`HttpNetwork`): the app's proxy (the system's by default: `HTTPS_PROXY`/`HTTP_PROXY` and `NO_PROXY`,
  else the OS settings; none; or one given, with credentials), loopback always direct; and the environment's
  `SSLConfiguration` the JetBrains way: `verifyHostCertificate` and a client certificate (PEM with a PKCS#8,
  encrypted PKCS#8 or PKCS#1 key, or PKCS#12), its passphrase in `clientCertificatePassphrase`. `editora http`
  takes `--proxy`, `--no-proxy` and `-k`/`--insecure`
- **Checks and scripts:** `@assert`/`@capture`, plus JavaScript handlers and pre-request scripts
  through Node.js (`NodeResponseScripts`)
- **cURL** import and export, and the **command-line runner** (`HttpCli`)
- **Response history** (`com.editora.http.history`): Editora's `http-history/*.json` format (schema 5) with
  its masking and merge rules. Saves take a file lock and re-read the file, so two apps can share one
  history.

Package and module are still `com.editora.http`, so Editora can switch to this artifact by deleting
its copy. The few Editora helpers the engine used are in `com.editora.http.support`. They keep the
same class names; `ProcessRunner`, `AtomicFileWrite`, `Vfs` and `ConfigManager` are cut down to what
the engine calls (`AtomicFileWrite` is local-only here; Editora's version also handles SFTP).

Changes from Editora's copy:
- `HttpLayout` is new (public).
- `com.editora.http.history` is new. It copies `config.HttpResponseHistory` (records, merge, keys, masking)
  and the conversion half of `ui.HttpHistoryEntry`. Saving is cross-process: a file lock, then a re-read and
  merge. Files from a newer schema, or that cannot be read, are never overwritten.
- `HttpCli.main(String programName, List<String> args)` is new, so an embedding app (`arana http`)
  can use its own name.
- `Messages` defaults to English when nobody calls `init` (the engine used outside Editora).
- Four `HttpFile` line classifiers are package-private instead of private (for `HttpLayout`).
- Messages are the 162 engine keys from Editora's bundles plus four for GraphQL, 22 for OAuth 2.0, 12 for importing and 8 for the network, in all
  eight languages (en, it,
  es, fr, pt, de, nl, pl).
- `GRAPHQL` requests are sent (`GraphQl`); Editora's copy refuses them.
- Importing OpenAPI, Swagger and Postman (`ApiImport`, `OpenApiImport`, `PostmanImport`) is new. It adds
  `jackson-dataformat-yaml`.
- Proxies and TLS settings (`HttpNetwork`, `HttpClientService.setProxy`/`setVerifyCertificates`) are new.
- OAuth 2.0 (`OAuth2`, `OAuthLoopback`) is new: `HttpClientService.setOAuthAgent` gives it a browser, and
  `HttpCli` prints the sign-in page and tries to open it.
- `DebugScriptsIntegrationTest` and one `LaunchConfig` assertion stay in Editora (they test its
  debugger).

```bash
mvn install     # 589 tests; installs io.github.adriandeleon:editora-http (the pom's version) to ~/.m2
```
