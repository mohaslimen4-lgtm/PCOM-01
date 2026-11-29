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
    if repos == "socket.io-parser":
        package_name = "socketio/socket.io"
    if repos== "webpack-dev-server":
        package_name = "webpack/webpack-dev-server"  
    if repos== "inquirer":
        package_name = "SBoudrias/Inquirer.js" 
    if repos== "validator":
        package_name = "validatorjs/validator.js"
    if repos== "srvx":
        package_name = "indutny/bn.js"             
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
    "dataset.csv",
    mode="a",
    index=False,
    header=True if not os.path.exists("dataset.csv") else False,
    na_rep="null",
    encoding="utf-8"
     )

    print("Full Package saved!")    
