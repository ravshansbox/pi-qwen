# pi-qwen

Qwen OAuth provider extension for pi.

## Install

```bash
pi install npm:@ravshansbox/pi-qwen
```

Add `-l` to install it in project settings.

## Usage

Pi loads the extension from `./index.ts` and registers a `qwen` provider:

- Qwen OAuth device-code login via `/login qwen`
- Uses the Qwen OAuth endpoint discovered from login credentials
- Exposes only `coder-model`, matching qwen-code behaviour
- Applies Qwen/DashScope request headers and payload normalisation needed for `coder-model`

Sign in and select the model:

```text
/reload
/login qwen
/model
```

Then select `qwen/coder-model`.

## Development

```bash
pnpm install
pnpm run check
```

## Releases

A push to `main` that passes the release checks creates a release, even for docs or CI changes. Features and breaking changes keep their usual version bumps; other changes get a patch release. Rapid pushes can be combined into one release.
