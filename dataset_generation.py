import requests
import time
import tarfile
import io
import json
from datetime import date
from semantic_version import Version, NpmSpec
import os
import pandas as pd
from datetime import datetime, timedelta, timezone
from dotenv import load_dotenv
import re

load_dotenv()
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")
HEADERS = {
    "Authorization": f"Bearer {GITHUB_TOKEN}",
    "Accept": "application/vnd.github+json",
   }
    
MAX_RETRIES = 6
MIN_DELAY = 0.5          # seconds between requests
MAX_BACKOFF = 60         # cap for exponential backoff
TIMEOUT = 30

_session = requests.Session()
_cache = {}
_last_request_time = 0.0


def get_request(url, use_cache=True):
    global _last_request_time

    if use_cache and url in _cache:
        return _cache[url]

    all_data = []
    current_url = url
    visited_urls = set()

    while current_url:
        if current_url in visited_urls:
            break
        visited_urls.add(current_url)

        headers = HEADERS if "github" in current_url else {}
        page_data = None

        for attempt in range(MAX_RETRIES):
            # Proactive throttling: keep a minimum gap between requests
            elapsed = time.time() - _last_request_time
            if elapsed < MIN_DELAY:
                time.sleep(MIN_DELAY - elapsed)

            try:
                response = _session.get(current_url, headers=headers, timeout=TIMEOUT)
            except (requests.ConnectionError, requests.Timeout) as e:
                wait = min(2 ** (attempt + 1), MAX_BACKOFF)
                print(
                    f"Network error ({e}). Retrying in {wait}s "
                    f"(attempt {attempt + 1}/{MAX_RETRIES})..."
                )
                time.sleep(wait)
                continue
            finally:
                _last_request_time = time.time()

            status = response.status_code
            

            # 1) GitHub primary rate limit exhausted
            if status == 403 and response.headers.get("X-RateLimit-Remaining") == "0":
                reset = int(response.headers.get("X-RateLimit-Reset", 0))
                wait = max(reset - int(time.time()), 0) + 1
                print(f"GitHub rate limit reached. Waiting {wait}s...")
                time.sleep(wait)
                continue

            # 2) Server tells us exactly how long to wait
            if status in (403, 429, 503) and "Retry-After" in response.headers:
                try:
                    wait = int(response.headers["Retry-After"])
                except ValueError:
                    wait = 5
                print(f"Throttled. Server asks to wait {wait}s...")
                time.sleep(wait + 1)
                continue

            # 3) 429 / 5xx without Retry-After: exponential backoff + jitter
            if status == 429 or status >= 500:
                wait = min(2 ** (attempt + 1), MAX_BACKOFF) + random.uniform(0, 1)
                print(
                    f"HTTP {status}. Waiting {wait:.1f}s "
                    f"(attempt {attempt + 1}/{MAX_RETRIES})..."
                )
                time.sleep(wait)
                continue

            # 4) Everything else: raise on error, otherwise parse JSON
            response.raise_for_status()
            page_data = response.json()
            break
        else:
            raise RuntimeError(f"Giving up after {MAX_RETRIES} retries: {current_url}")

        if isinstance(page_data, list):
            all_data.extend(page_data)
        else:
            # Non-list response (e.g., a single dict object)
            all_data = page_data
            break

        next_link = response.links.get("next")
        current_url = next_link["url"] if next_link and "url" in next_link else None

    if use_cache:
        _cache[url] = all_data

    return all_data
def check_vulnerability(package_version, vulnerability_range):
    x = vulnerability_range.split(",")[0].strip() 
    y = vulnerability_range.split(",")[1].strip() if len(vulnerability_range.split(",")) > 1 else None
    version = Version(package_version)
    spe_x = NpmSpec(x)
    spe_y = NpmSpec(y) if y else None
    if spe_x.match(version) and (spe_y.match(version) if spe_y else True):
        return True
    else:
        return False
def get_all_issues(repo, since="2025-07-01T00:00:00Z"):
    all_items = []
    page = 1

    while True:
        url = (
            f"https://api.github.com/repos/{repo}/issues"
            f"?state=all&since={since}&per_page=100&page={page}"
        )
    #url = f"https://api.github.com/repos/{repo}/issues?state=all&since=2025-07-01T00:00:00Z&per_page=100"
        data = get_request(url)
    
    #return data
        if not data:          # empty page -> no more data
            break

        all_items.extend(data)

        page += 1

    return all_items   
def get_all_ghsa(repo):
    all_items = []
    page = 1

    while True:
        url = (
            f"https://api.github.com/advisories"
            f"?ecosystem=npm&affects={repo}&per_page=100&page={page}"
        )
        data = get_request(url)

        if not data:          # empty page -> no more data
            break

        all_items.extend(data)

        page += 1

    return all_items        
def remove_duplicates(data):
    result = [
        item for item in data
        if not item.get("summary", "").lower().startswith("duplicate")
    ]

    return result     
repositories = [
    "@adonisjs/lucid", "@aiondadotcom/mcp-ssh", "@angular/animations", "@angular/build",
    "@angular/common", "@angular/compiler", "@angular/core", "@angular/forms",
    "@angular/material", "@angular/platform-browser", "@angular/platform-server", "@angular/ssr",
    "@anthropic-ai/sandbox-runtime", "@anthropic-ai/sdk", "@apify/actors-mcp-server", "@apollo/gateway",
    "@apollo/server", "@astrojs/cloudflare", "@astrojs/mdx", "@astrojs/node",
    "@astrojs/react", "@astrojs/vercel", "@auth0/auth0-spa-js", "@aws-sdk/types",
    "@azure/identity", "@azure/msal-node", "@azure/storage-blob", "@babel/compat-data",
    "@babel/core", "@babel/generator", "@babel/helper-compilation-targets", "@babel/helper-globals",
    "@babel/helper-module-imports", "@babel/helper-module-transforms", "@babel/helpers", "@babel/parser",
    "@babel/runtime", "@babel/template", "@babel/traverse", "@babel/types",
    "@better-auth/oauth-provider", "@better-auth/scim", "@better-auth/sso", "@better-auth/stripe",
    "@budibase/server", "@builder.io/qwik-city", "@bytebase/dbhub", "@capacitor/core",
    "@capgo/cli", "@ckeditor/ckeditor5-html-support", "@clerk/backend", "@clerk/express",
    "@clerk/react-router", "@clickhouse/client", "@cloudflare/vite-plugin", "@contentful/mcp-server",
    "@elastic/elasticsearch", "@electron/asar", "@electron/rebuild", "@esbuild/linux-x64",
    "@eslint-community/eslint-utils", "@eslint-community/regexpp", "@eslint/core", "@eslint/js",
    "@eslint/plugin-kit", "@fastify/busboy", "@fastify/compress", "@fastify/oauth2",
    "@fastify/rate-limit", "@fastify/sensible", "@fastify/session", "@fastify/static",
    "@fastify/swagger", "@fastify/websocket", "@fedify/fedify", "@google-cloud/storage",
    "@graphql-codegen/cli", "@graphql-tools/schema", "@grpc/grpc-js", "@hapi/hapi",
    "@hono/node-server", "@hookform/resolvers", "@img/colour", "@ionic/angular",
    "@ionic/react", "@jest/schemas", "@jest/types", "@langchain/openai",
    "@medusajs/medusa", "@mockoon/cli", "@mockoon/commons-server", "@modelcontextprotocol/inspector",
    "@modelcontextprotocol/sdk", "@modelcontextprotocol/server-filesystem", "@musistudio/claude-code-router", "@nestjs/cache-manager",
    "@nestjs/cli", "@nestjs/common", "@nestjs/config", "@nestjs/core",
    "@nestjs/event-emitter", "@nestjs/microservices", "@nestjs/mongoose", "@nestjs/schematics",
    "@nestjs/throttler", "@node-red/editor-api", "@node-red/runtime", "@nuxt/kit",
    "@nuxt/ui", "@octokit/request", "@openai/codex", "@opentelemetry/api-logs",
    "@opentelemetry/core", "@opentelemetry/exporter-prometheus", "@opentelemetry/resources", "@opentelemetry/sdk-node",
    "@oxc-project/types", "@payloadcms/next", "@prisma/client", "@radix-ui/react-compose-refs",
    "@radix-ui/react-dialog", "@radix-ui/react-primitive", "@radix-ui/react-slot", "@react-native-community/cli",
    "@react-router/dev", "@react-router/node", "@redocly/cli", "@remix-run/node",
    "@rhinostone/swig-django", "@rhinostone/swig-jinja2", "@rhinostone/swig-twig", "@rsdoctor/rspack-plugin",
    "@rspack/core", "@sentry/node", "@sentry/node-core", "@simplewebauthn/server",
    "@smithy/config-resolver", "@smithy/types", "@standard-schema/spec", "@strapi/strapi",
    "@sveltejs/adapter-auto", "@sveltejs/adapter-vercel", "@sveltejs/kit", "@sveltejs/vite-plugin-svelte",
    "@swc/html", "@tanstack/react-query", "@tanstack/router-core", "@tauri-apps/api",
    "@tauri-apps/cli", "@testing-library/jest-dom", "@tiptap/core", "@tiptap/extension-link",
    "@tootallnate/once", "@types/estree", "@types/node", "@types/react",
    "@types/react-dom", "@typescript-eslint/eslint-plugin", "@typescript-eslint/parser", "@typescript-eslint/project-service",
    "@typescript-eslint/scope-manager", "@typescript-eslint/type-utils", "@typescript-eslint/types", "@typescript-eslint/typescript-estree",
    "@typescript-eslint/utils", "@typescript-eslint/visitor-keys", "@vendure/core", "@vitejs/plugin-rsc",
    "@vitejs/plugin-vue", "@vitest/mocker", "@vitest/pretty-format", "@vitest/spy",
    "@vue/compiler-sfc", "@vue/server-renderer", "@vue/test-utils", "@workos-inc/authkit-react-router",
    "@xmldom/xmldom", "@zereight/mcp-gitlab", "acorn", "adm-zip",
    "agenda", "agent-base", "ai", "ajv",
    "algoliasearch", "ansi-escapes", "ansi-styles", "app-builder-lib",
    "argon2", "asynckit", "autoprefixer", "aws-cdk-lib",
    "axios", "babel-loader", "baseline-browser-mapping", "basic-ftp",
    "bcryptjs", "better-auth", "better-sqlite3", "bitcoinjs-lib",
    "bn.js", "body-parser", "bootstrap", "bowser",
    "brace-expansion", "browserslist", "builder-util-runtime", "camelcase",
    "chai", "chalk", "cheerio", "chokidar",
    "chrome-devtools-mcp", "chrome-launcher", "chromedriver", "ci-info",
    "codemirror", "color-name", "commander", "compression",
    "concurrently", "content-type", "cookie", "cors",
    "cosmiconfig", "css-loader", "css-tree", "csstype",
    "csv-parse", "cypress", "dayjs", "debug",
    "devalue", "diff", "directus", "dom-accessibility-api",
    "domhandler", "dompurify", "domutils", "dotenv",
    "drizzle-kit", "drizzle-orm", "effect", "ejs",
    "electerm", "electron", "electron-builder", "electron-to-chromium",
    "electron-updater", "elysia", "ember-source", "engine.io",
    "enhanced-resolve", "entities", "es-object-atoms", "esbuild",
    "eslint", "eslint-scope", "espree", "esquery",
    "eventemitter3", "execa", "expo", "express",
    "express-fileupload", "express-handlebars", "express-session", "express-validator",
    "fast-xml-parser", "fastify", "fastq", "fflate",
    "file-entry-cache", "file-type", "finalhandler", "find-my-way",
    "firebase-admin", "flat-cache", "flatted", "follow-redirects",
    "form-data", "fs-extra", "get-tsconfig", "glob",
    "globals", "got", "graphql", "graphql-ws",
    "grunt", "h3", "handlebars", "happy-dom",
    "helmet", "highcharts", "hono", "http-proxy-agent",
    "http-proxy-middleware", "https-proxy-agent", "iconv-lite", "immer",
    "immutable", "import-fresh", "ini", "inquirer",
    "ioredis", "ip-address", "is-wsl", "isexe",
    "isolated-vm", "isomorphic-git", "jest", "jest-worker",
    "jiti", "joi", "jose", "jotai",
    "jquery", "js-beautify", "js-cookie", "js-tokens",
    "js-yaml", "jsdom", "jsonata", "jsonfile",
    "jsonpath", "jsonpath-plus", "jsonwebtoken", "jspdf",
    "jws", "katex", "keycloak-js", "keyv",
    "knex", "knowns", "koa", "konva",
    "ky", "launch-editor", "lerna", "lexical",
    "lighthouse", "lightningcss", "lightningcss-linux-x64-gnu", "link-preview-js",
    "linkedom", "linkifyjs", "liquidjs", "lit",
    "lodash", "lodash-es", "lru-cache", "mailparser",
    "mapbox-gl", "maplibre-gl", "mariadb", "markdown-it",
    "marked", "matrix-js-sdk", "mcp-remote", "mcp-server-kubernetes",
    "md-editor-v3", "mdast-util-to-hast", "media-typer", "meilisearch",
    "mermaid", "mime", "minimatch", "minipass",
    "mjml", "mocha", "monaco-editor", "mongodb",
    "mongodb-memory-server", "mongoose", "morgan", "mssql",
    "msw", "multer", "multiparty", "mute-stream",
    "mysql2", "nanoid", "nanostores", "netmask",
    "next", "nock", "node-forge", "node-gyp",
    "node-html-parser", "node-opcua", "node-rsa", "nodemailer",
    "nodemon", "npm", "nuxt", "nuxt-og-image",
    "nx", "obug", "oidc-provider", "open",
    "openid-client", "ora", "otplib", "p-limit",
    "p-locate", "p-map", "p-queue", "p-retry",
    "pac-resolver", "pacote", "pako", "papaparse",
    "parse-server", "parse5", "path-scurry", "path-to-regexp",
    "payload", "pdfjs-dist", "pdfkit", "pdfmake",
    "pg", "phoenix", "picomatch", "pixi.js",
    "playwright", "playwright-core", "pnpm", "postcss",
    "postcss-selector-parser", "preact", "pretty-format", "proxy-agent",
    "proxy-from-env", "puppeteer-core", "qs", "quasar",
    "range-parser", "raw-body", "react", "react-dom",
    "react-hook-form", "react-is", "react-native", "react-router",
    "react-router-dom", "react-server-dom-webpack", "react-toastify", "react-window",
    "recharts", "redis", "remix", "remotion",
    "rimraf", "rolldown", "rollup", "sanitize-html",
    "sass", "scheduler", "selenium-webdriver", "semver",
    "send", "sequelize", "serialize-javascript", "seroval",
    "serve-static", "serverless", "sharp", "shell-quote",
    "shescape", "shiki", "side-channel", "side-channel-list",
    "signalk-server", "simple-git", "slate", "sm-crypto",
    "smol-toml", "snowflake-sdk", "socket.io-parser", "source-map",
    "sqlite3", "srvx", "storybook", "stream-json",
    "string-width", "strip-ansi", "strip-json-comments", "style-dictionary",
    "superagent", "supertest", "supports-color", "svelte",
    "svgo", "swagger-typescript-api", "swr", "systeminformation",
    "tar", "tar-fs", "tar-stream", "tedious",
    "testcafe", "tinyexec", "tinyglobby", "toml",
    "tough-cookie", "ts-api-utils", "ts-pattern", "tsdown",
    "turndown", "type-fest", "type-is", "typeorm",
    "typescript", "ua-parser-js", "undici", "undici-types",
    "unzipper", "update-browserslist-db", "uuid", "valibot",
    "validator", "viem", "vite", "vite-plugin-dts",
    "vite-plugin-static-copy", "vitest", "vm2", "vue",
    "vue-i18n", "wagmi", "wait-on", "waku",
    "webdriverio", "webidl-conversions", "webpack", "webpack-dev-middleware",
    "webpack-dev-server", "websocket-driver", "whatwg-mimetype", "whatwg-url",
    "which", "whistle", "wrangler", "wrap-ansi",
    "ws", "yaml", "yauzl", "zod",
    "zustand","n8n",
    "openclaw",
]
repositories = [
   # "openclaw",
  #  "flowise",
   # "ghost",
   # "nocodb",
   ##"apostrophe",
   # "astro",
   # "flowise-components",
   # "@openzeppelin/contracts-upgradeable",
   # "tinymce",
    #"fuxa-server",
    #"@openzeppelin/contracts",
  #  "fast-uri",
   # "@backstage/plugin-scaffolder-backend",
   # "9router",
    #"xmldom",
   # "protobufjs",
  #  "@haxtheweb/haxcms-nodejs",
   # "angular",
    #"ckeditor4",
   # "fast-jwt",
    #"next-auth",
   # "@nyariv/sandboxjs",
    #"jsrsasign",
   # "nodebb",
   # "joplin",
    #"swagger-ui",
    #"vite-plus",
   # "orval",
    #"@directus/api",
    #"@evershop/evershop",
    #"strapi",
   # "codewhale",
    #"@backstage/plugin-techdocs-node",
    #"deepseek-tui",
    #"n8n-mcp",
   # "sillytavern",
    #"renovate",
    #"uptime-kuma",
    #"@oneuptime/common",
   # "clawdbot",
   # "@lobehub/chat",
   # "@apostrophecms/import-export",
    
   # "trigger.dev",
   # "open-webui",
   # "react-server-dom-turbopack",
    #"react-server-dom-parcel",
    #"@tinacms/cli",
    #"trix",
    #"network-ai",
    #"@saltcorn/server",
   # "elliptic",
  #  "matrix-appservice-irc",
 #   "matrix-react-sdk",
    #"serve",
   # "msgpack5",
  #  "@actual-app/sync-server",
    #"@keystone-6/core",
   # "tarteaucitronjs",
  #  "@strapi/plugin-users-permissions",
   # "@paperclipai/server",
    #"locutus",
  #  "vega",
    #"editor.md",
    #"steal",
    #"urijs",
   # "url-parse",
    #"ep_etherpad-lite",
    #"@nuxt/nitro-server",
   # "@highcharts/dashboards",
  #  "obsidian-tc",
   # "@aborruso/ckan-mcp-server",
    #"unleash-server",
    #"@sync-in/server",
    #"jodit",
    #"@asymmetric-effort/specifyjs",
    #"budibase",
   # "@hulumi/policies",
   # "@auth0/nextjs-auth0",
   # "studiocms",
   # "mattermost-desktop",
   # "snyk-broker",
  # "jquery-ui",
   # "hermes-engine",
   # "express-cart",
   # "total.js",
  #  "hapi",
  #  "@intlify/vue-i18n-core",
   # "petite-vue-i18n",
   # "@backstage/backend-defaults",
   # "music-metadata",
  #  "@budibase/backend-core",
  #  "@steipete/summarize",
  #  "@frangoteam/fuxa",
   # "@evomap/evolver",
    #"openpgp",
    #"prismjs",
    #"rsshub",
    #"safe-eval",
    #"parse-url",
    #"aaptjs",
    #"codebase-memory-mcp",
    #"@backstage/plugin-catalog-backend",
   # "@intlify/core-base",
   # "@intlify/core",
   # "@highcharts/grid-pro",
    #  "ckeditor5",
    #"@vitest/browser",

    #"@builder.io/qwik",
    #"tinacms",
    #"generator-jhipster",
   # "@quasar/app-vite",
   # "@nestjs/platform-fastify",
   # "decompress",
   # "moment",
   # "mppx",
   # "mcp-searxng",
   # "meshcentral",
   # "magicmirror",
   # "muhammara",
   
   # "auth0-js",
    #"mathjs",
    #"lodash-amd",
    #"@tinacms/graphql",
   # "apollo-server-core",
   # "convict",
   # "@grackle-ai/server",
   # "oneuptime",
    ##"@perfood/couch-auth",
   # "vega-functions",
   # "passport-wsfed-saml2",
   # "froala-editor",
   # "vditor",
   # "xlsx",
   # "yarn",
   # "sweetalert2",
    #"total4",
    #"dojo",
    #"rendertron",
   # "public",
   # "bootstrap-sass",
   # "keystone",
   # "js-toml",
   # "@libp2p/gossipsub",
   # "@nuxt/webpack-builder",
   # "@nuxt/rspack-builder",
   # "@hapi/content",
   # "@nuxt/vite-builder",
   # "i18next-http-backend",
   # "@modelcontextprotocol/server",
   # "@sentry/nextjs",
   # "@backstage/plugin-techdocs-backend",
  #  "exifreader",
   # "@sap/approuter",
   # "re2",
   # "@dynatrace-oss/dynatrace-mcp-server",
   # "@backstage/plugin-auth-backend",
   # "showdown",
   # "@adonisjs/bodyparser",
   # "i18next-http-middleware",
   # "@earendil-works/pi-coding-agent",
   # "protobufjs-cli",
   # "@strapi/admin",
   # "langsmith",
    #"kysely",
    #"angular-expressions",
    #"@clerk/nextjs",
 #  "@fastify/middie",
  #  "psitransfer",
   # "unhead",
   # "@feathersjs/authentication-oauth",
    #"mercurius",
 #   "parse-dashboard",
  #  "yapi-vendor",
  #  "apollo-server",
   # "libxmljs",
  #  "@finos/git-proxy",
    #"@node-saml/node-saml",
    #"snyk",
    #"erxes",
    #"code-server",
    #"ses",
    #"jquery-validation",
    #"xml-crypto",
   # "mongosh",
   # "mongo-express",
   # "glance",
   # "hummus",
   # "valine",
   # "convert-svg-core",
   # "auth0-lock",
   # "xdlocalstorage",
   # "yui",
   # "materialize-css",
   # "@uppy/companion",
   # "realms-shim",
   # "aws-iot-device-sdk-v2",
   # "ecstatic",
   # "safer-eval",
   # "remarkable",
   # "cross-spawn",
    #"i18next",
   # "aedes",
   # "tiny-secp256k1",
   # "@sveltejs/adapter-node",
    #"@grpc/grpc-js-xds",
    #"@tsparticles/mcp-server",
    #"@enspirit/elo",
   # "content",
   # "decode-uri-component",
   # "@graphql-tools/executor-legacy-ws",
    #"@ckeditor/ckeditor5-engine",
    #"@angular/router",
    #"@tanstack/start-server-core",
    #"@opennextjs/cloudflare",
    #"@adonisjs/http-server",
   # "@backstage/plugin-kubernetes-backend",
    #"pbkdf2",
    #"@openclaw/feishu",
    #"@astrojs/netlify",
    #"cline",
    #"cyberchef",
    #"@nuxtjs/mdc",
    #"@frontmcp/adapters",
    #"crypto-js",
    #"@nuxt/devtools",
   # "dssrf",
   # "@prompty/core",
    #"@auth/core",
    #"react-dev-utils",
    #"@cyclonedx/cdxgen",
    #"expr-eval",
    #"@theia/ai-chat-ui",
    #"@theia/ai-editor",
   # "@theia/ai-core",
   # "@theia/ai-claude-code",
   # "@theia/ai-code-completion",
   # "@theia/ai-chat",
   # "@mariozechner/pi-coding-agent",
   # "@lobehub/lobehub",
   # "@remix-run/server-runtime",
   # "@angular/service-worker",
   # "tmp",
   # "image-size",
   # "@hulumi/baseline",
   # "@typebot.io/js",
    "samlify",
    "@clerk/fastify",
    "@clerk/nuxt",
    "@clerk/astro",
    "@excalidraw/excalidraw",
    "@fastify/express",
    "@fastify/reply-from",
    "@payloadcms/graphql",
    "opencc",
    "express-xss-sanitizer",
    "pdf-image",
    "@pdfme/schemas",
    "@siteboon/claude-code-ui",
    "@langchain/community",
    "@nguniversal/common",
    "agents",
    "set-in",
    "quill",
    "vuetify",
    "@sentry/astro",
    "@workos-inc/authkit-nextjs",
    "@strapi/core",
    "mailgen",
    "parse",
    "@plone/volto",
    "mcp-markdownify-server",
    "passport-saml",
    "node-saml",
    "agnai",
    "layui",
    "dset",
    "@jmondi/url-to-png",
    "socket.io",
    "@strapi/plugin-content-manager",
    "@janhq/core",
    "jose-node-esm-runtime",
    "jose-node-cjs-runtime",
    "stimulsoft-dashboards-js",
    "@cubejs-backend/api-gateway",
    "openmct",
    "@vrite/sdk",
    "blamer",
    "@strapi/utils",
    "@soketi/soketi",
    "sails",
    "llhttp",
    "keycloak-connect",
    "@sequelize/core",
    "node-jose",
    "simple-markdown",
    "json-pointer",
    "nadesiko3",
    "node-red-dashboard",
    "browserify-shim",
    "feathers-sequelize",
    "loader-utils",
    "mxgraph",
    "@ckeditor/ckeditor5-markdown-gfm",
    "raneto",
    "node-fetch",
    "@backstage/techdocs-common",
    "docsify",
    "codecov",
    "mysql",
    "statics-server",
    "connect",
    "notevil",
    "node-ipc",
    "mixme",
    "bson",
    "json-ptr",
    "jointjs",
    "object-path",
    "ftp-srv",
    "uap-core",
    "parsel",
    "bin-links",
    "http-live-simulator",
    "@commercial/subtext",
    "lodash.defaultsdeep",
    "buttle",
    "serialize-to-js",
    "slp-validate",
    "slpjs",
    "dns-sync",
    "dojox",
    "ids-enterprise",
    "localhost-now",
    "m-server",
    "@materializecss/materialize",
    "simplehttpserver",
    "@theia/core",
    "@waline/client",
    "terser",
    "html-minifier",
    "mcp-ssh-manager",
    "node-opcua-client",
    "xo-server",
    "ag-psd",
    "@microsoft/aspire-cli-linux-x64",
    "@microsoft/aspire-cli-linux-arm64",
    "@microsoft/aspire-cli-osx-arm64",
    "@microsoft/aspire-cli-osx-x64",
    "@microsoft/aspire-cli",
    "@microsoft/aspire-cli-linux-musl-x64",
    "odf-kit",
    "@hapi/joi",
    "@sigstore/oci",
    "@intlify/shared",
    "@highcharts/grid-lite",
    "mcp-sanitizer",
    "dd-trace",
    "@fallow-cli/fallow-node",
    "fallow",
    "@storybook/addon-vitest",
    "@storybook/core",
    "@storybook/experimental-addon-test",
    "@storybook/core-server",
    "@storybook/addon-mcp",
    "@graphql-tools/utils",
    "@modelcontextprotocol/client",
    "uploadfs",
    "@apostrophecms/form",
    "@tanstack/vue-start",
    "@tanstack/react-start",
    "@tanstack/solid-start",
    "@appium/support",
    "@tinacms/app",
    "@payloadcms/plugin-multi-tenant",
    "@payloadcms/storage-s3",
    "@backstage/plugin-proxy-backend",
    "@backstage/plugin-scaffolder-backend-module-confluence-to-markdown",
    "@backstage/plugin-scaffolder-backend-module-bitbucket-cloud",
    "@backstage/plugin-scaffolder-backend-module-bitbucket-server",
    "tinypool",
    "piscina",
    "@xhmikosr/decompress",
    "scim-patch",
    "@openzeppelin/confidential-contracts",
    "@aws/lsp-codewhisperer",
    "suneditor",
    "@deepstream/server",
    "request-filtering-agent",
    "next-tinacms-azure",
    "@cyclonedx/cyclonedx-npm",
    "mcp-from-openapi",
    "@dicebear/core",
    "@dicebear/initials",
    "@arikusi/deepseek-mcp-server",
    "sublinear-time-solver",
    "defuddle",
    "@whyour/qinglong",
    "mlflow",
    "extract-zip",
    "deepmerge-ts",
    "@ooples/token-optimizer-mcp",
    "hashi-vault-js",
    "@nx/azure-cache",
    "mathlive",
    "@nocobase/plugin-collection-sql",
    "velocityjs",
    "linkify-it",
    "@tak-ps/cloudtak",
    "@fedify/vocab-runtime",
    "@asymmetric-effort/nogginlessdom",
    "@grackle-ai/mcp",
    "@conform-to/dom",
    "@grackle-ai/powerline",
    "repomix",
    "auth-fetch-mcp",
    "neotoma",
    "i18next-fs-backend",
    "@bitbonsai/mcpvault",
    "@sveltia/cms",
    "@openzeppelin/wizard",
    "ts-deepmerge",
    "@theia/ai-ide",
    "@agenticmail/core",
    "@agenticmail/api",
    "fabric",
    "@hapi/wreck",
    "@hulumi/drift",
    "cordova-plugin-inappbrowser",
    "dbgate-api",
    "browserstack-runner",
    "@remix-run/router",
    "@wonderwhy-er/desktop-commander",
    "@enderfga/claw-orchestrator",
    "blitz",
    "@boxlite-ai/boxlite",
    "turbo",
    "@haxtheweb/video-player",
    "@haxtheweb/open-apis",
    "@budibase/worker",
    "jsondiffpatch",
    "openlearnx",
    "@gitlawb/openclaude",
    "@github/copilot",
    "fast-xml-builder",
    "nitro",
    "nitropack",
    "next-intl",
    "ssrfcheck",
    "exiftool-vendored",
    "thrift",
    "@clerk/hono",
    "@clerk/clerk-js",
    "@clerk/tanstack-react-start",
    "@clerk/shared",
    "rwsdk",
    "@saltcorn/data",
    "compressing",
    "paperclipai",
    "dbgate-web",
    "genieacs",
    "@mobilenext/mobile-mcp",
    "@stablelib/cbor",
    "fast-filesystem-mcp",
    "lodash.template",
    "lodash.omit",
    "lodash.unset",
    "Haraka",
    "replicator",
    "@mikro-orm/core",
    "postiz",
    "@pdfme/common",
    "@dicebear/converter",
    "@apollo/query-planner",
    "underscore",
    "@openclaw/voice-call",
    "@keep-network/tbtc-v2",
    "clevertap-web-sdk",
    "dottie",
    "terriajs-server",
    "n8n-nodes-base",
    "@ensdomains/ens-contracts",
    "@enclave-vm/core",
    "pannellum",
    "swiper",
    "@cubejs-backend/server-core",
    "enclave-vm",
    "@orval/core",
    "deephas",
    "@tryghost/portal",
    "billboard.js",
    "@backstage/plugin-scaffolder-node",
    "outray",
    "opencode-ai",
    "aws-sdk",
    "@remix-run/react",
    "vega-selections",
    "apidoc-core",
    "langchain",
    "@trpc/server",
    "misskey-js",
    "formio",
    "tryton-sao",
    "@sentry/google-cloud-serverless",
    "@sentry/nuxt",
    "@sentry/sveltekit",
    "@sentry/remix",
    "@sentry/aws-serverless",
    "@sentry/solidstart",
    "@sentry/bun",
    "@sentry/nestjs",
    "zx",
    "md-to-pdf",
    "@dependencytrack/frontend",
    "@apollo/composition",
    "flowise-ui",
    "expr-eval-fork",
    "rollbar",
    "fiora",
    "financejs",
    "@nubosoftware/node-static",
    "algoliasearch-helper",
    "color-string",
    "element-plus",
    "@ckeditor/ckeditor5-clipboard",
    "@escape.tech/graphql-armor-max-depth",
    "express-gateway",
    "@oakserver/oak",
    "hfs",
    "@workos-inc/authkit-remix",
    "@node-saml/passport-saml",
    "private-ip",
    "@account-kit/smart-contracts",
    "taylored",
    "@misskey-dev/summaly",
    "@cloudflare/workers-oauth-provider",
    "react-draft-wysiwyg",
    "@directus/storage-driver-s3",
    "aws-cdk",
    "utils-extend",
    "vxe-table",
    "@directus/app",
    "@fastify/multipart",
    "@umbraco-cms/backoffice",
    "@lodestar/reqresp",
    "@solana/web3.js",
    "useragent",
    "snyk-gradle-plugin",
    "markdown-to-jsx",
    "ggit",
    "@openc3/tool-common",
    "squirrelly",
    "@scrypted/server",
    "@scrypted/core",
    "@discordjs/opus",
    "ag-grid-enterprise",
    "ag-grid-community",
    "@fastly/js-compute",
    "summernote",
    "ip",
    "pug",
    "pug-code-gen",
    "njwt",
    "braces",
    "libxmljs2",
    "@kindspells/astro-shield",
    "plotly.js",
    "nuxt-api-party",
    "@adobe/css-tools",
    "bootbox",
    "hexo",
    "mathjax",
    "tree-kit",
    "hellojs",
    "matrix-appservice-bridge",
    "@strapi/database",
    "@keystone-6/auth",
    "bignum",
    "jsreport",
    "@fastify/passport",
    "nunjucks",
    "markdown-pdf",
    "request",
    "node-static",
    "json-logic-js",
    "@braintree/sanitize-url",
    "jellyfin-web",
    "eta",
    "jsuites",
    "jszip",
    "serve-lite",
    "@curveball/a12n-server",
    "ms",
    "mootools",
    "rgb2hex",
    "electron-markdownify",
    "css-what",
    "@hapi/hoek",
    "hoek",
    "jose-browser-runtime",
    "moment-timezone",
    "oauth2-server",
    "@actions/core",
    "glob-parent",
    "deep-get-set",
    "mout",
    "fast-string-search",
    "querymen",
    "@finastra/nestjs-proxy",
    "jpeg-js",
    "semantic-release",
    "devcert",
    "semver-regex",
    "keyget",
    "@strikeentco/set",
    "traceroute",
    "dot",
    "hashbrown-cms",
    "tree-kill",
    "gitbook",
    "hexo-admin",
    "hawk",
    "bootstrap-table",
    "shiba",
    "dijit",
    "converse.js",
    "deap",
    "sds",
    "pidusage",
    "simditor",
    "jquery.json-viewer",
    "madlib-object-utils",
    "fullpage.js",
    "express-openid-connect",
    "ungit",
    "bodymen",
    "libnested",
    "minimist",
    "swagger-ui-dist",
    "reveal.js",
    "@finastra/ssr-pages",
    "jquery-file-upload",
    "karma",
    "fastify-multipart",
    "js-data",
    "node-sass",
    "putil-merge",
    "bmoor",
    "cached-path-relative",
    "colors",
    "shelljs",
    "scratch-svg-renderer",
    "jquery.terminal",
    "is-my-json-valid",
    "msrcrypto",
    "jsx-slack",
    "lazysizes",
    "is-svg",
    "starkbank-ecdsa",
    "@sap-cloud-sdk/core",
    "dotty",
    "kindeditor",
    "opencv",
    "jsoneditor",
    "fastify-static",
    "datatables.net",
    "set-value",
    "@theia/mini-browser",
    "mpath",
    "detect-character-encoding",
    "@npmcli/arborist",
    "forms",
    "merge-deep",
    "xmlhttprequest-ssl",
    "mversion",
    "fastify-csrf",
    "npm-user-validate",
    "droppy",
    "pomelo-monitor",
    "bootstrap-select",
    "google-closure-library",
    "canvas",
    "servey",
    "bestzip",
    "safe-object2",
    "jpv",
    "merge",
    "mongodb-query-parser",
    "sockjs",
    "multi-ini",
    "giting",
    "decal",
    "async-git",
    "nats",
    "fs-path",
    "ssri",
    "schema-inspector",
    "highlight.js",
    "socket.io-file",
    "node-red",
    "http-proxy",
    "sandbox",
    "saml2-js",
    "yeoman-genrator",
    "json-serializer",
    "ibm_db",
    "lodash.mergewith",
    "lodash.merge",
    "takeapeek",
    "bleach",
    "marky-markdown",
    "loopback",
    "ag-grid",
    "tomato",
    "loopback-connector-mongodb",
    "static-eval",
    "bl",
    "flatmap-stream",
    "eslint-config-eslint",
    "mqtt",
    "st",
    "rollup-plugin-server",
    "generator-jhipster-kotlin",
    "aegir",
    "vp-toolkit",
    "status-board",
    "mixin-deep",
    "assign-deep",
    "http-file-server",
    "harp",
    "jwt-simple",
    "angular-http-server",
    "bracket-template",
    "mqtt-packet",
    "defaults-deep",
    "mcstatic",
    "html-pages",
    "html-janitor",
    "mapbox.js",
    "hekto",
    "crud-file-server",
    "uglify-js",
    "@theia/request",
    "@theia/terminal",
    "@convex-dev/auth",
    "html-minifier-next",
    "@pinepaper.studio/mcp-server",
    "powershell-mcp",
    "@imrrd/powershell-mcp",
    "ruflo",
    "storyblok-backup",
    "@appium/storage-plugin",
    "@bitcoin-js/tiny-secp256k1-asmjs",
    "safari-mcp",
    "obsidian-sync-mcp",
    "@doist/todoist-mcp",
    "@openeudi/openid4vp",
    "@apireno/domshell",
    "@connorbritain/mssql-mcp-core",
    "@connorbritain/mssql-mcp-reader",
    "@connorbritain/mssql-mcp-writer",
    "@connorbritain/mssql-mcp-server",
    "install-artifact-from-github",
    "outstatic",
    "@augment-vir/node",
    "@libp2p/crypto",
    "code-review-mcp-server",
    "@nuxt/vite-server",
    "@sveltejs/adapter-static",
    "@sveltejs/adapter-cloudflare",
    "@opentelemetry/instrumentation-http",
    "@nuxt/schema",
    "@astrojs/solid-js",
    "@astrojs/svelte",
    "@nocobase/plugin-action-custom-request",
    "@ohif/extension-dicom-pdf",
    "@effect/platform",
    "altair-koa-middleware",
    "altair-fastify-plugin",
    "altair-express-middleware",
    "altair-static",
    "@nuxt/content",
    "node-opcua-server",
    "node-opcua-address-space",
    "moleculer",
    "filecoin-pin",
    "@payloadcms/storage-vercel-blob",
    "@sd-jwt/core",
    "@sd-jwt/decode",
    "@signalk/resources-provider",
    "@nx/gradle",
    "@nx/maven",
    "@eeacms/volto-chatbot",
    "@cedar-policy/cedar-wasm",
    "@sylphx/pdf-reader-mcp",
    "@waline/vercel",
    "mem0ai",
    "graphql-scalars",
    "re2js",
    "@modelcontextprotocol/node",
    "@modelcontextprotocol/hono",
    "@better-auth/drizzle-adapter",
    "@better-auth/kysely-adapter",
    "satori",
    "dcmjs",
    "postal-mime",
    "@strands-agents/sdk",
    "@rog0x/mcp-docker-tools",
    "@justice8096/sagemath-mcp-server",
    "@rog0x/mcp-git-tools",
    "@vitest/ui",
    "@modelcontextprotocol/express",
    "@modelcontextprotocol/server-legacy",
    "@apostrophecms/ai-helper",
    "@apostrophecms/passport-bridge",
    "@apostrophecms/login-recaptcha",
    "@apostrophecms/login-hcaptcha",
    "@apostrophecms/db-connect",
    "@qwik.dev/core",
    "nodejs-whisper",
    "git-diff",
    "@tinacms/web-components",
    "@langchain/mongodb",
    "react-jhipster",
    "@payloadcms/db-d1-sqlite",
    "@payloadcms/db-postgres",
    "@payloadcms/db-vercel-postgres",
    "@payloadcms/db-sqlite",
    "@payloadcms/plugin-form-builder",
    "@backstage/plugin-auth-backend-module-cloudflare-access-provider",
    "@backstage/plugin-catalog-backend-module-bitbucket-server",
    "@backstage/plugin-scaffolder-backend-module-sentry",
    "@backstage/plugin-auth-node",
    "@insumermodel/mppx-token-gate",
    "@insumermodel/mppx-condition-gate",
    "@backstage/plugin-search-backend",
    "@backstage/plugin-search-backend-module-elasticsearch",
    "@backstage/plugin-scaffolder-backend-module-github",
    "@backstage/plugin-scaffolder-backend-module-gitlab",
    "@backstage/plugin-scaffolder-backend-module-azure",
    "@backstage/plugin-catalog-backend-module-gitlab",
    "@backstage/plugin-auth-backend-module-oidc-provider",
    "@backstage/plugin-catalog-backend-module-azure",
    "@backstage/plugin-catalog-backend-module-aws",
    "@payloadcms/db-mongodb",
    "@quasar/ssl-certificate",
    "@quasar/cli",
    "@quasar/render-ssr-error",
    "@quasar/icongenie",
    "@payloadcms/plugin-ecommerce",
    "@payloadcms/plugin-stripe",
    "@payloadcms/plugin-mcp",
    "@payloadcms/plugin-import-export",
    "@langchain/redis",
    "@simple-git/argv-parser",
    "@socket.io/cluster-engine",
    "proxy-addr",
    "@nx/docker",
    "@openclaw/matrix",
    "@openclaw/googlechat",
    "@openclaw/msteams",
    "@capacitor/ios",
    "@capacitor/android",
    "@opentelemetry/instrumentation-oracledb",
    "@opentelemetry/instrumentation-mongoose",
    "@opentelemetry/instrumentation-mysql",
    "@opentelemetry/instrumentation-mysql2",
    "@opentelemetry/instrumentation-cassandra-driver",
    "@opentelemetry/instrumentation-pg",
    "@opentelemetry/instrumentation-tedious",
    "@opentelemetry/instrumentation-knex",
    "fast-copy",
    "prosemirror-view",
    "@orpc/zod",
    "probe-image-size",
    "@a2ui/web_core",
    "figlet",
    "code-ollama",
    "xhtml-purifier",
    "@bsv/wallet-toolbox-client",
    "@bsv/wallet-toolbox-mobile",
    "@bsv/wallet-toolbox",
    "@fecommunity/reactpress",
    "@openc3/vue-common",
    "@novu/js",
    "@roomi-fields/notebooklm-mcp",
    "source-map-js",
    "msdoc-viewer",
    "@file-viewer/doc",
    "paella-core",
    "@platejs/core",
    "@libp2p/peer-store",
    "@tinacms/auth",
    "@orpc/server",
    "@vendure/dashboard",
    "node-opcua-transport",
    "yayson",
    "frontmcp",
    "@jhb.software/payload-alt-text-plugin",
    "@argos-ci/core",
    "omniroute",
    "@eigenpal/docx-editor-core",
    "@eigenpal/docx-editor-react",
    "@openhop/server",
    "functype-mcp-server",
    "@yeger/turbo-graph",
    "nuxt-ollama",
    "@typespec/compiler",
    "@typespec/openapi3",
    "colord",
    "@deepseek-ai/dsh-client-connection",
    "@sap/cds-mtxs",
    "@typespec/spector",
    "@toon-format/toon",
    "claude-code-templates",
    "@platejs/docx-io",
    "@humanfs/node",
    "@faker-js/faker",
    "@appium/base-driver",
    "@hono/oauth-providers",
    "libreoffice-convert",
    "n8n-nodes-sqlite3",
    "@logtape/syslog",
    "consciousness-explorer",
    "mediasoup",
    "@platejs/media",
    "browse-mcp",
    "urllib",
    "pickem",
    "gettext-converter",
    "@nocobase/server",
    "next-video",
    "@nocobase/plugin-backups",
    "next-tinacms-s3",
    "next-tinacms-cloudinary",
    "next-tinacms-dos",
    "@logto/tunnel",
    "@contentful/mcp-tools",
    "claude-faf-mcp",
    "faf-mcp",
    "grok-faf-mcp",
    "@geolens/sdk",
    "@rhinostone/swig-core",
    "@rhinostone/swig",
    "@medplum/core",
    "@trigger.dev/core",
    "jsii-diff",
    "ngx-extended-pdf-viewer",
    "@nx/powerpack-shared-fs-cache",
    "@nx/powerpack-gcs-cache",
    "@nx/s3-cache",
    "@nx/powerpack-azure-cache",
    "@nx/shared-fs-cache",
    "@nx/powerpack-s3-cache",
    "@nx/gcs-cache",
    "@tryghost/activitypub",
    "@apostrophecms/seo",
    "@nocobase/plugin-notification-in-app-message",
    "@phun-ky/defaults-deep",
    "@aws-amplify/codegen-ui-react",
    "@aws/agentcore",
    "@hypequery/clickhouse",
    "qti-neon",
    "@novu/application-generic",
    "@wakaru/cli",
    "@anephenix/hub",
    "@aws-cdk/aws-codebuild",
    "danger",
    "@opentelemetry/propagator-jaeger",
    "@astrojs/rss",
    "mcp-memory-keeper",
    "@genql/cli",
    "@andrea9293/mcp-documentation-server",
    "obsidian-local-rest-api",
    "tidgi",
    "@feathersjs/commons",
    "safeinstall-cli",
    "@jsonbored/gittensory-mcp",
    "@grackle-ai/auth",
    "@grackle-ai/plugin-core",
    "@grackle-ai/runtime-sdk",
    "Openclaw",
    "@hey-api/openapi-ts",
    "sigstore",
    "@sigstore/verify",
    "wetty",
    "@jshookmcp/jshook",
    "@cedar-policy/authorization-for-expressjs",
    "@microsoft/kiota-http-fetchlibrary",
    "line-desktop-mcp",
    "@cardano402/mcp-server",
    "better-helperjs",
    "@mcptoolshop/backpropagate",
    "@sigstore/core",
    "@actual-app/web",
    "devbridge-autocomplete",
    "@actual-app/cli",
    "@merill/lokka",
    "@jhb.software/payload-cloudinary-plugin"
]

def extract_github_owner_repo(metadata):
    """Extracts GitHub owner/repo string from npm metadata."""
    info = metadata.get('repository', {})
    print(info)
    url = info.get('url', '') 
    if not url: return None
    match = re.search(r'github\.com/([^/]+)/([^/\.]+)', url)
    if match: return f"{match.group(1)}/{match.group(2)}"
    return None
print(len(repositories))
for repos in repositories:
    
    package_name=repos#.split("/")[1]
    url ="https://registry.npmjs.org/" + repos
    package = get_request(url)
    package_name=extract_github_owner_repo(package)
    
    if repos== "@anthropic-ai/claude-code":
        package_name = "anthropics/claude-code"             
############ versions###########
    versions = package.get("versions", {})
    ti = package.get("time", {}) # list containing the version and the creation time of the version
    all_data = []

############ created at###########
    created_at = package.get("time", {}).get("created")
    for version, t in ti.items():
        
        row = {}
        if version == "created" or version == "modified" or "-" in version or "alpha" in version or "beta" in version or "rc" in version:
            continue
        if date.fromisoformat(t[:10]) > date.fromisoformat("2026-06-30") or date.fromisoformat(t[:10]) < date.fromisoformat("2025-07-01"):
            continue
    ############## PURL ############
        purl = f"pkg:npm/{package.get('name')}@{version}"
    ######### published at ############
        published_at = t
    ######### unpacked size ############
        unpacked_size = versions.get(version, {}).get("dist", {}).get("unpackedSize")
    ######### file count ############   
        file_count = versions.get(version, {}).get("dist", {}).get("fileCount")
    ######### dependency count ############
        dependency_count = len(versions.get(version, {}).get("dependencies") or {})
        optional_dependency_count = len(versions.get(version, {}).get("optionalDependencies") or {})
        peer_dependency_count = len(versions.get(version, {}).get("peerDependencies") or {})
        dev_dependency_count = len(versions.get(version, {}).get("devDependencies") or {})
        bundled = versions.get(version, {}).get("bundleDependencies") or versions.get(version, {}).get("bundledDependencies") or []
        bundled_dependency_count = len(set(bundled))
        print("--------------------------------")
        print("Version:", version)
        row["purl"] = purl
        row["package_created_at"] = created_at
        row["published_at"] = published_at
        row["unpacked_size"] = unpacked_size
        row["file_count"] = file_count
        row["dependency_count"] = dependency_count
        row["optional_dependency_count"] = optional_dependency_count
        row["peer_dependency_count"] = peer_dependency_count
        row["dev_dependency_count"] = dev_dependency_count
        row["bundled_dependency_count"] = bundled_dependency_count
        print("PURL:", purl)
       # print("Commit date:", published_at)
       # print("Unpacked size:", unpacked_size)
       # print("File count:", file_count)
       # print("Dependency count:", dependency_count)
       # print("Optional dependency count:", optional_dependency_count) 
       # print("Peer dependency count:", peer_dependency_count)
       # print("Dev dependency count:", dev_dependency_count)
       # print("Bundled dependency count:", bundled_dependency_count)
    ############package_downloads_M############
        year = 2026
        month = 6
        i=0
        while(year,month)>=(2025,7):
            last_day = 30 if month in [4, 6, 9, 11] else 28 if month == 2 else 31 
            start=date(year,month,1)
            end=date(year,month,last_day)
            package_downloads_URL=f"https://api.npmjs.org/downloads/range/{start}:{end}/{repos}"
            downloads_data = get_request(package_downloads_URL)
            package_downloads_days_M = len(downloads_data.get("downloads", []))    
            package_downloads_M = sum(download.get("downloads", 0) for download in downloads_data.get("downloads", []))
            # print(f"package_downloads_M{i}:", package_downloads_M)
            row["package_downloads_M"+str(i)] = package_downloads_M
            row["package_download_days_observed_M"+str(i)] = package_downloads_days_M
            # print(f"package_downloads_days_M{i}:", package_downloads_days_M)
            times= package.get("time", {})
            package_stable_release_count_M=0
            for v, value in times.items():
                if v == "created" or v == "modified":
                    continue
                publish=date.fromisoformat(value[:10])    
                if start <= publish <= end:
                    if "beta" not in v and "alpha" not in v and "rc" not in v and "pre" not in v and "a" not in v and "b" not in v:
                        package_stable_release_count_M += 1
            # print(f"package_stable_release_count_M{i}:", package_stable_release_count_M)
            row["package_stable_release_count_M"+str(i)] = package_stable_release_count_M
        ###### issues: opened, reopened, closed ########
            issues_opened_count_M=0
            issues_closed_count_M=0
            issues_reopened_count_M=None
            issues_open_at_month_end_M=0
            pull_requests_opened_M=0
            pull_requests_closed_unmerged_M=0
            pull_requests_merged_M=0
            pull_requests_reopened_M=None
            pull_requests_open_at_month_end_M=0

            url = f"https://api.github.com/repos/{package_name}/issues?state=all&since=2025-07-01T00:00:00Z&per_page=100"
            
            issues = get_request(url)
            
            for issue in issues:
                is_pr = "pull_request" in issue
                
                if start <= date.fromisoformat(issue.get("created_at")[:10]) <= end:
                    if not is_pr:
                            issues_opened_count_M = issues_opened_count_M + 1 if issues_opened_count_M is not None else 1
                    else:
                        pull_requests_opened_M = pull_requests_opened_M + 1 if pull_requests_opened_M is not None else 1
                if  issue.get("closed_at") is not None:      
                    if start <= date.fromisoformat(issue.get("closed_at")[:10]) <= end:
                        if not is_pr:
                            issues_closed_count_M = issues_closed_count_M + 1 if issues_closed_count_M is not None else 1
                        else:
                            if issue.get('pull_request', {}).get('merged_at'):
                                pull_requests_merged_M = pull_requests_merged_M + 1 if pull_requests_merged_M is not None else 1
                            else:
                                pull_requests_closed_unmerged_M = pull_requests_closed_unmerged_M + 1 if pull_requests_closed_unmerged_M is not None else 1
                #######this later 
                if date.fromisoformat(issue.get("created_at")[:10])<=end and (issue.get("closed_at") is None or date.fromisoformat(issue.get("closed_at")[:10])>end):
                    if not is_pr:
                        issues_open_at_month_end_M = issues_open_at_month_end_M + 1 if issues_open_at_month_end_M is not None else 1
                    else:
                        pull_requests_open_at_month_end_M = pull_requests_open_at_month_end_M + 1 if pull_requests_open_at_month_end_M is not None else 1
                              
            #issue_open_URL = f"https://api.github.com/search/issues?q=repo:{repo}+is:issue+created:{start}..{end}"
            #issue_closed_URL = f"https://api.github.com/search/issues?q=repo:{repo}+is:issue+closed:{start}..{end}"
            #issue_reopened_URL=f"https://api.github.com/search/issues?q=repo:{repo}+is:issue+is:open+updated:{start}..{end}"
            #issue_at_month_end_URL=f"https://api.github.com/search/issues?q=repo:{repo}+is:issue"
            #issues_open=get_request(issue_open_URL)
            #issues_closed=get_request(issue_closed_URL)
            #issues_reopened=get_request(issue_reopened_URL)
            #issues_at_month_end=get_request(issue_at_month_end_URL)
            
            #issues_open_at_month_end_M = sum(1 for iss in issues_at_month_end.get("items", []) if datetime(year, month, last_day, 23, 59, 59, tzinfo=timezone.utc) <= datetime.fromisoformat(iss.get("created_at").replace("Z", "+00:00")) < datetime(year, month, last_day, 23, 59, 59, tzinfo=timezone.utc) + timedelta(seconds=1))      
            #issues_opened_count_M=issues_open["total_count"] #len(issues_open.get("items", []))
            #issues_closed_count_M=issues_closed["total_count"] #len(issues_closed.get("items", []))
            #issues_reopened_count_M=issues_reopened["total_count"] #len(issues_reopened.get("items", []))

        ###### pull requests: opened, merged, closed unmerged, reopened ########    
            #pull_open_URL=f"https://api.github.com/search/issues?q=repo:{repo}+is:pr+created:{start}..{end}"
           # pull_closed_URL=f"https://api.github.com/search/issues?q=repo:{repo}+is:pr+is:unmerged+closed:{start}..{end}"
           # pull_merged_URL=f"https://api.github.com/search/issues?q=repo:{repo}+is:pr+merged:{start}..{end}"
           # pull_reopened_URL=f"https://api.github.com/search/issues?q=repo:{repo}+is:pr+is:open+updated:{start}..{end}"
           # pull_opened_at_month_end_M_URL=f"https://api.github.com/search/issues?q=repo:{repo}+is:pr"
           # pull_opened=get_request(pull_open_URL)
           # pull_opened_at_month_end=get_request(pull_opened_at_month_end_M_URL)
           # pull_closed=get_request(pull_closed_URL)
           # pull_merged=get_request(pull_merged_URL)
            #pull_reopened=get_request(pull_reopened_URL)
            #pull_requests_opened_M=None
            #pull_requests_closed_unmerged_M=None
            #pull_requests_merged_M=None
            #pull_requests_reopened_M=None
            #pull_requests_opened_M=pull_opened["total_count"] #len(pull_opened.get("items", []))
            #pull_requests_closed_unmerged_M=pull_closed["total_count"] #len(pull_closed)
            #pull_requests_merged_M=pull_merged["total_count"] #len(pull_merged.get("items", []))
           # pull_requests_reopened_M=pull_reopened["total_count"] #len(pull_reopened.get("items", []))
            #pull_requests_open_at_month_end_M = sum(1 for pull in pull_opened_at_month_end.get("items", []) if datetime.fromisoformat(pull.get("created_at")[:10]) <= datetime(year, month, last_day)) 
            row["issues_opened_M"+str(i)] = issues_opened_count_M
            row["issues_reopened_M"+str(i)] = issues_reopened_count_M
            row["issues_closed_M"+str(i)] = issues_closed_count_M
            row["issues_open_at_month_end_M"+str(i)] = issues_open_at_month_end_M
           # print(f"issues_open_at_month_end_M{i}:", issues_open_at_month_end_M)
            row["pull_requests_opened_M"+str(i)] = pull_requests_opened_M
            row["pull_requests_merged_M"+str(i)] = pull_requests_merged_M
            row["pull_requests_closed_unmerged_M"+str(i)] = pull_requests_closed_unmerged_M 
            row["pull_requests_reopened_M"+str(i)] = pull_requests_reopened_M
            row["pull_requests_open_at_month_end_M"+str(i)] = pull_requests_open_at_month_end_M 
           # print(f"pull_requests_open_at_month_end_M{i}:", pull_requests_open_at_month_end_M)  
           # print(f"issues_opened_count_M{i}:", issues_opened_count_M)
           # print(f"issues_reopened_count_M{i}:", issues_reopened_count_M)
           # print(f"issues_closed_count_M{i}:", issues_closed_count_M)
           # print(f"pull_requests_opened_M{i}:", pull_requests_opened_M)
           # print(f"pull_requests_merged_M{i}:", pull_requests_merged_M)
           # print(f"pull_requests_closed_unmerged_M{i}:", pull_requests_closed_unmerged_M)
            if month == 1:
                month = 12
                year -= 1
            else:
                month -= 1
            i += 1
              
        
    ##### ghsa low, moderate, high, critical, unknown  count before 07.2026 (prediction time)############
        ghsa_url = f"https://api.github.com/advisories?ecosystem=npm&affects={repos}&per_page=100"
        ghsa_low_count=0
        ghsa_moderate_count=0  
        ghsa_high_count=0
        ghsa_critical_count=0
        ghsa_unknown_count=0
        ghsa_data = remove_duplicates(get_request(ghsa_url))
        print(len(ghsa_data))
        #ghsa_data=get_all_ghsa(package_name)
        for advisory in ghsa_data:
            ##if only a specific version is affected keep the two lines below 
            #vulnerable_ranges = [
       #    v["vulnerable_version_range"]
        #   for v in advisory["vulnerabilities"]]
       #    is_vulnerable = any(check_vulnerability(version, r.replace(" ", "")) for r in vulnerable_ranges)   
            if date.fromisoformat(advisory.get("published_at")[:10]) < date.fromisoformat("2026-07-01") :#and is_vulnerable:
                if advisory.get("severity") == "low" :
                    ghsa_low_count += 1
                elif advisory.get("severity") == "medium" :
                    ghsa_moderate_count += 1
                elif advisory.get("severity") == "high" :
                    ghsa_high_count += 1
                elif advisory.get("severity") == "critical":
                    ghsa_critical_count += 1
                else:
                    ghsa_unknown_count += 1
        row["ghsa_low_count"] = ghsa_low_count
        row["ghsa_moderate_count"] = ghsa_moderate_count
        row["ghsa_high_count"] = ghsa_high_count
        row["ghsa_critical_count"] = ghsa_critical_count
        row["ghsa_unknown_count"] = ghsa_unknown_count            
       # print("ghsa_low_count:", ghsa_low_count)
        # print("ghsa_moderate_count:", ghsa_moderate_count)  
        # print("ghsa_high_count:", ghsa_high_count)
        # print("ghsa_critical_count:", ghsa_critical_count)
        # print("ghsa_unknown_count:", ghsa_unknown_count)
    
        year = 2026
        month = 6
        i=0    
    #####if advisory.get("severity") == "low" and check_vulnerability(version, advisory.get("vulnerable_version_range")):
        while(year,month)>=(2025,7):
            last_day = 30 if month in [4, 6, 9, 11] else 28 if month == 2 else 31 
            start=date(year,month,1)
            end=date(year,month,last_day)
            ghsa_low_count_M=0
            ghsa_moderate_count_M=0
            ghsa_high_count_M=0
            ghsa_critical_count_M=0
            ghsa_unknown_count_M=0
            for advisory in ghsa_data: 
            ##if only a specific version is affected keep the two lines below 
            #vulnerable_ranges = [ v["vulnerable_version_range"] for v in advisory["vulnerabilities"]]
            #is_vulnerable = any(check_vulnerability(version, r.replace(" ", "")) for r in vulnerable_ranges)
                if start <= date.fromisoformat(advisory.get("published_at")[:10]) <= end :#and is_vulnerable:
                    if advisory.get("severity") == "low"  :
                        ghsa_low_count_M += 1
                    elif advisory.get("severity") == "medium" :
                        ghsa_moderate_count_M += 1
                    elif advisory.get("severity") == "high" :
                        ghsa_high_count_M += 1
                    elif advisory.get("severity") == "critical":
                        ghsa_critical_count_M += 1
                    else:
                        ghsa_unknown_count_M += 1
            row["ghsa_low_count_M"+str(i)] = ghsa_low_count_M
            row["ghsa_moderate_count_M"+str(i)] = ghsa_moderate_count_M
            row["ghsa_high_count_M"+str(i)] = ghsa_high_count_M
            row["ghsa_critical_count_M"+str(i)] = ghsa_critical_count_M
            row["ghsa_unknown_count_M"+str(i)] = ghsa_unknown_count_M            
           # print(f"ghsa_low_count_M{i}:", ghsa_low_count_M)
           # print(f"ghsa_moderate_count_M{i}:", ghsa_moderate_count_M)  
           # print(f"ghsa_high_count_M{i}:", ghsa_high_count_M)
           # print(f"ghsa_critical_count_M{i}:", ghsa_critical_count_M)
           # print(f"ghsa_unknown_count_M{i}:", ghsa_unknown_count_M)
            i+= 1
            if month == 1:
                month = 12
                year -= 1
            else:
                month -= 1
    ######predicition Goal#############
        target_ghsa_low_count_90d=0
        target_ghsa_moderate_count_90d=0
        target_ghsa_high_count_90d=0
        target_ghsa_critical_count_90d=0
        target_ghsa_unknown_count_90d=0
        for advisory in ghsa_data:
            ##if only a specific version is affected keep the two lines below 
      #  vulnerable_ranges = [ v["vulnerable_version_range"] for v in advisory["vulnerabilities"]]
       # is_vulnerable = any(check_vulnerability(version, r.replace(" ", "")) for r in vulnerable_ranges)
            if date.fromisoformat("2026-07-01") <= date.fromisoformat(advisory.get("published_at")[:10]) < date.fromisoformat("2026-09-28"):# and is_vulnerable:
                if advisory.get("severity") == "low":
                    target_ghsa_low_count_90d += 1
                elif advisory.get("severity") == "medium":
                    target_ghsa_moderate_count_90d += 1
                elif advisory.get("severity") == "high":
                    target_ghsa_high_count_90d += 1
                elif advisory.get("severity") == "critical":
                    target_ghsa_critical_count_90d += 1
                else:
                    target_ghsa_unknown_count_90d += 1
        row["target_ghsa_low_count_90d"] = target_ghsa_low_count_90d
        row["target_ghsa_moderate_count_90d"] = target_ghsa_moderate_count_90d
        row["target_ghsa_high_count_90d"] = target_ghsa_high_count_90d
        row["target_ghsa_critical_count_90d"] = target_ghsa_critical_count_90d
        row["target_ghsa_unknown_count_90d"] = target_ghsa_unknown_count_90d
        all_data.append(row)            
        # print("target_ghsa_low_count_90d:", target_ghsa_low_count_90d)
        # print("target_ghsa_moderate_count_90d:", target_ghsa_moderate_count_90d)
        # print("target_ghsa_high_count_90d:", target_ghsa_high_count_90d)
        # print("target_ghsa_critical_count_90d:", target_ghsa_critical_count_90d)
        # print("target_ghsa_unknown_count_90d:", target_ghsa_unknown_count_90d)            
    df = pd.DataFrame(all_data)
    df.to_csv(
    "dataset_newdata.csv",
    mode="a",
    index=False,
    header=True if not os.path.exists("dataset.csv") else False,
    na_rep="null",
    encoding="utf-8"
     )

    print("Full Package saved!")    
