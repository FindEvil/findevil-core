# Third-party licenses

Generated on 2026-12-15 from installed Python packages (`requirements.txt`) and frontend production dependencies (`frontend/findevilanalyzer/package.json`).

This file is an inventory for distribution and review. Find Evil Core source is licensed under the GNU Affero General Public License v3.0 (see [LICENSE](LICENSE) and [LICENSING.md](LICENSING.md)). Find Evil Forensics enterprise-only modules are proprietary (see [LICENSE-ENTERPRISE](LICENSE-ENTERPRISE)). Narrative notes for selected components remain in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Flagged copyleft and non-OSI container licenses are summarized in [docs/licensing/dependency-review.md](docs/licensing/dependency-review.md).

## Runtime containers and sidecars (not Python/npm packages)

| Component | Pin | Declared license (verify before redistribution) |
| --- | --- | --- |
| Elasticsearch | `docker.elastic.co/elasticsearch/elasticsearch:8.15.2` | Elastic License 2.0 (ELv2) / SSPL v1 (8.15.2 predates the AGPL option; tracked in #285) |
| Redis | `redis:7-alpine` | Through Redis 7.2: BSD-3-Clause; Redis 7.4+: RSALv2/SSPLv1 (exact tag resolution depends on image digest) |
| PostgreSQL | `postgres:15-alpine` (compose) | PostgreSQL License |
| Speakeasy sidecar | `backend/services/sandbox_speakeasy/` | `speakeasy-emulator` MIT; transitive `unicorn` **GPL-2.0-only**; `pefile` MIT |
| MemProcFS worker | `backend/memory/` image (release tarballs) | MemProcFS AGPL-3.0; LeechCore GPL-3.0; see `docs/memory/license-inventory.md` |

## Python packages (`requirements.txt` install set)

| Package | Version | License | URL |
| --- | --- | --- | --- |
| amqp | 5.2.0 | BSD | http://github.com/celery/py-amqp |
| asgiref | 3.8.1 | BSD; BSD-3-Clause | https://github.com/django/asgiref/ |
| attrs | 24.2.0 | MIT | https://www.attrs.org/en/stable/changelog.html |
| autobahn | 26.11.2 | MIT | https://autobahn.readthedocs.io/ |
| Automat | 24.8.1 | Copyright (c) 2014
Rackspace

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.; MIT | https://github.com/glyph/automat/ |
| backports.zstd | 1.8.1 | PSF-2.0 | https://github.com/rogdham/backports.zstd |
| billiard | 4.2.1 | BSD | https://github.com/celery/billiard |
| boto3 | 1.35.36 | Apache-2.0 | https://github.com/boto/boto3 |
| botocore | 1.35.99 | Apache-2.0 | https://github.com/boto/botocore |
| brotli | 1.2.1 | MIT | https://github.com/google/brotli |
| cbor2 | 6.3.0 | MIT | https://cbor2.readthedocs.io/en/latest/versionhistory.html |
| celery | 5.4.0 | BSD; BSD-3-Clause | https://docs.celeryq.dev/ |
| certifi | 2026.11.20 | MPL-2.0; Mozilla Public License 2.0 (MPL 2.0) | https://github.com/certifi/python-certifi |
| cffi | 2.0.0 | MIT | https://cffi.readthedocs.io/en/latest/whatsnew.html |
| channels | 4.1.0 | BSD | http://github.com/django/channels |
| channels-redis | 4.2.0 | BSD | http://github.com/django/channels_redis/ |
| charset-normalizer | 3.5.3 | MIT | https://github.com/jawah/charset_normalizer/blob/master/CHANGELOG.md |
| click | 8.3.3 | BSD-3-Clause | https://github.com/pallets/click/ |
| click-didyoumean | 0.3.1 | MIT | https://github.com/click-contrib/click-didyoumean |
| click-plugins | 1.1.1.2 | BSD; New BSD | https://github.com/click-contrib/click-plugins |
| click-repl | 0.3.0 | MIT | https://github.com/untitaker/click-repl |
| constantly | 23.10.4 | MIT | https://github.com/twisted/constantly |
| cryptography | 50.0.0 | BSD-3-Clause | https://github.com/pyca/cryptography |
| daphne | 4.2.2 | BSD | https://github.com/django/daphne |
| dfir_ntfs | 1.1.20 | GPL-3.0 | UNKNOWN |
| diskcache | 5.6.3 | Apache-2.0 | http://www.grantjenks.com/docs/diskcache/ |
| diskcache-stubs | 5.6.3.6.20240818 | Apache-2.0 | https://github.com/phi-friday/diskcache-stubs |
| Django | 5.2.20 | BSD-3-Clause | https://www.djangoproject.com/ |
| django-celery-results | 2.5.1 | BSD | https://github.com/celery/django-celery-results |
| django-cors-headers | 4.5.0 | MIT | https://github.com/adamchainz/django-cors-headers |
| django-elasticsearch-dsl | 7.4 | Apache-2.0; BSD | https://github.com/sabricot/django-elasticsearch-dsl |
| djangorestframework | 3.18.3 | BSD-3-Clause | https://www.django-rest-framework.org |
| djangorestframework_simplejwt | 5.5.1 | MIT | https://github.com/jazzband/djangorestframework-simplejwt |
| elasticsearch | 7.17.13 | Apache-2.0 | https://github.com/elastic/elasticsearch-py |
| elasticsearch-dsl | 7.4.1 | Apache-2.0 | https://github.com/elasticsearch/elasticsearch-dsl-py |
| gitdb | 4.0.12 | BSD | https://github.com/gitpython-developers/gitdb |
| GitPython | 3.2.1 | BSD-3-Clause | https://github.com/gitpython-developers/GitPython/blob/main/doc/source/changes.rst |
| grpcio | 1.86.0 | Apache-2.0 | https://grpc.io |
| grpcio-tools | 1.86.0 | Apache-2.0 | https://grpc.io |
| gunicorn | 27.0.1 | MIT | https://gunicorn.org |
| h11 | 0.16.0 | MIT | https://github.com/python-hyper/h11 |
| hyperlink | 21.0.0 | MIT | https://github.com/python-hyper/hyperlink |
| idna | 3.15 | BSD-3-Clause | https://github.com/kjd/idna |
| incremental | 24.7.2 | MIT | https://github.com/twisted/incremental |
| inflate64 | 1.0.4 | LGPL-2.1-or-later | https://inflate64.readthedocs.io/ |
| Jinja2 | 3.1.6 | BSD | https://github.com/pallets/jinja/ |
| jmespath | 1.1.0 | MIT | https://github.com/jmespath/jmespath.py |
| jsonschema | 4.23.0 | MIT | https://github.com/python-jsonschema/jsonschema |
| jsonschema-specifications | 2025.9.1 | MIT | https://github.com/python-jsonschema/jsonschema-specifications |
| kombu | 5.4.2 | BSD; BSD-3-Clause | https://kombu.readthedocs.io |
| libesedb-python | 20240420 | LGPL-3.0-or-later | UNKNOWN |
| libewf-python | 20260924 | LGPL-3.0-or-later | https://github.com/libyal/libewf |
| libscca-python | 20260527 | LGPL-3.0-or-later | https://github.com/libyal/libscca |
| libvhdi-python | 20260901 | LGPL-3.0-or-later | https://github.com/libyal/libvhdi |
| libvmdk-python | 20260714 | LGPL-3.0-or-later | https://github.com/libyal/libvmdk |
| lz4 | 4.3.3 | BSD | https://github.com/python-lz4/python-lz4 |
| MarkupSafe | 3.0.4 | BSD-3-Clause | https://github.com/pallets/markupsafe/ |
| msgpack | 1.2.4 | Apache-2.0 | https://msgpack.org/ |
| multivolumefile | 0.2.3 | LGPL-2.1-or-later | https://github.com/miurahr/multivolume |
| olefile | 0.47 | BSD | https://www.decalage.info/python/olefileio |
| packaging | 25.0 | Apache-2.0; BSD | https://github.com/pypa/packaging |
| pillow | 13.0.0 | MIT-CMU | https://python-pillow.org |
| prompt_toolkit | 3.0.48 | BSD | https://github.com/prompt-toolkit/python-prompt-toolkit |
| protobuf | 7.36.2 | BSD-3-Clause | https://developers.google.com/protocol-buffers/ |
| psutil | 6.0.0 | BSD; BSD-3-Clause | https://github.com/giampaolo/psutil |
| psycopg | 3.2.9 | LGPL-3.0 | https://psycopg.org/ |
| psycopg-binary | 3.2.9 | LGPL-3.0 | https://psycopg.org/ |
| py7zr | 1.1.4 | LGPL-2.1-or-later | https://py7zr.readthedocs.io/ |
| pyasn1 | 0.6.5 | BSD-2-Clause | https://github.com/pyasn1/pyasn1 |
| pyasn1_modules | 0.4.1 | BSD | https://github.com/pyasn1/pyasn1-modules |
| pybcj | 1.0.8 | LGPL-2.1-or-later | https://pypi.org/project/pybcj |
| pycparser | 2.22 | BSD; BSD-3-Clause | https://github.com/eliben/pycparser |
| pycryptodomex | 3.21.0 | BSD; BSD, Public Domain; Public Domain | https://www.pycryptodome.org |
| PyJWT | 2.15.1 | MIT | https://github.com/jpadilla/pyjwt |
| pyOpenSSL | 26.4.0 | Apache-2.0 | https://pyopenssl.org/ |
| pyparsing | 3.3.2 | MIT | https://github.com/pyparsing/pyparsing/ |
| pyppmd | 1.3.1 | LGPL-2.1-or-later | https://pyppmd.readthedocs.io/ |
| pySigma | 1.2.0 | LGPL-2.1-only | https://github.com/SigmaHQ/pySigma |
| pySigma-backend-elasticsearch | 2.0.2 | LGPL-3.0 | https://github.com/SigmaHQ/pySigma-backend-elasticsearch |
| python-dateutil | 2.9.0post0 | Apache-2.0; BSD; Dual License | https://github.com/dateutil/dateutil |
| python-magic | 0.4.27 | MIT | http://github.com/ahupp/python-magic |
| pyvelociraptor | 0.1.14 | MIT | https://github.com/Velocidex/pyvelociraptor |
| PyYAML | 6.0.3 | MIT | https://pyyaml.org/ |
| rarfile | 4.2 | ISC | https://github.com/markokr/rarfile |
| redis | 8.2.1 | MIT | https://github.com/redis/redis-py |
| referencing | 0.37.0 | MIT | https://github.com/python-jsonschema/referencing |
| requests | 2.33.0 | Apache-2.0 | https://github.com/psf/requests |
| rpds-py | 2026.9.1 | MIT | https://github.com/crate-py/rpds |
| s3transfer | 0.10.4 | Apache-2.0 | https://github.com/boto/s3transfer |
| sentry-sdk | 3.0.2 | MIT | https://github.com/getsentry/sentry-python |
| service-identity | 24.1.0 | MIT | https://service-identity.readthedocs.io/en/stable/changelog.html |
| setuptools | 84.2.1 | MIT | https://github.com/pypa/setuptools |
| six | 1.16.0 | MIT | https://github.com/benjaminp/six |
| smmap | 5.0.3 | BSD; BSD-3-Clause | https://github.com/gitpython-developers/smmap |
| sqlparse | 0.6.0 | BSD | https://github.com/andialbrecht/sqlparse |
| texttable | 1.7.0 | MIT | https://github.com/foutaise/texttable/ |
| Twisted | 26.10.0 | MIT | https://twisted.org/ |
| txaio | 25.12.2 | MIT | https://txaio.readthedocs.io/ |
| types-PyYAML | 6.0.12.20261206 | Apache-2.0 | https://github.com/python/typeshed |
| typing_extensions | 4.15.0 | PSF-2.0 | https://github.com/python/typing_extensions |
| tzdata | 2024.2 | Apache-2.0 | https://github.com/python/tzdata |
| ujson | 6.1.0 | BSD-3-Clause | https://github.com/ultrajson/ultrajson |
| urllib3 | 2.8.0 | MIT | https://github.com/urllib3/urllib3/blob/main/CHANGES.rst |
| uvicorn | 0.55.0 | BSD-3-Clause | https://www.uvicorn.org/ |
| uvicorn-worker | 0.4.0 | BSD-3-Clause | https://github.com/Kludex/uvicorn-worker |
| vine | 5.1.0 | BSD | https://github.com/celery/vine |
| websockets | 17.4 | BSD-3-Clause | https://github.com/python-websockets/websockets |
| yarp | 1.0.33 | GPL-3.0 | UNKNOWN |
| zope.interface | 8.7 | ZPL-2.1 | https://github.com/zopefoundation/zope.interface |

_Count: 109 packages._

## Frontend production packages (`frontend/findevilanalyzer`)

| Package | Version | License | Repository |
| --- | --- | --- | --- |
| @alloc/quick-lru | 5.2.0 | MIT | https://github.com/sindresorhus/quick-lru |
| @babel/runtime | 7.29.7 | MIT | https://github.com/babel/babel |
| @date-fns/tz | 1.5.0 | MIT | https://github.com/date-fns/date-fns |
| @esbuild/linux-x64 | 0.25.12 | MIT | https://github.com/evanw/esbuild |
| @floating-ui/core | 1.8.0 | MIT | https://github.com/floating-ui/floating-ui |
| @floating-ui/dom | 1.8.0 | MIT | https://github.com/floating-ui/floating-ui |
| @floating-ui/react | 0.26.28 | MIT | https://github.com/floating-ui/floating-ui |
| @floating-ui/react-dom | 2.1.9 | MIT | https://github.com/floating-ui/floating-ui |
| @floating-ui/utils | 0.2.12 | MIT | https://github.com/floating-ui/floating-ui |
| @headlessui/react | 2.2.10 | MIT | https://github.com/tailwindlabs/headlessui |
| @hookform/resolvers | 3.10.0 | MIT | https://github.com/react-hook-form/resolvers |
| @img/colour | 1.1.0 | MIT | https://github.com/lovell/colour |
| @img/sharp-libvips-linux-x64 | 1.3.5 | LGPL-3.0-or-later | https://github.com/lovell/sharp-libvips |
| @img/sharp-libvips-linuxmusl-x64 | 1.3.5 | LGPL-3.0-or-later | https://github.com/lovell/sharp-libvips |
| @img/sharp-linux-x64 | 0.35.6 | Apache-2.0 | https://github.com/lovell/sharp |
| @img/sharp-linuxmusl-x64 | 0.35.6 | Apache-2.0 | https://github.com/lovell/sharp |
| @internationalized/date | 3.12.4 | Apache-2.0 | https://github.com/adobe/react-spectrum/tree/main/packages/@internationalized/date |
| @internationalized/number | 3.6.8 | Apache-2.0 | https://github.com/adobe/react-spectrum |
| @internationalized/string | 3.2.10 | Apache-2.0 | https://github.com/adobe/react-spectrum |
| @isaacs/nonrecursive-glob-match | 1.1.0 | BlueOak-1.0.0 |  |
| @jridgewell/gen-mapping | 0.3.13 | MIT | https://github.com/jridgewell/sourcemaps |
| @jridgewell/resolve-uri | 3.1.2 | MIT | https://github.com/jridgewell/resolve-uri |
| @jridgewell/sourcemap-codec | 1.5.5 | MIT | https://github.com/jridgewell/sourcemaps |
| @jridgewell/trace-mapping | 0.3.31 | MIT | https://github.com/jridgewell/sourcemaps |
| @next/env | 16.5.0 | MIT | https://github.com/vercel/next.js |
| @next/safe-image-optimization | 0.0.5 | MIT | https://github.com/vercel-labs/next-safe-image-optimization |
| @next/safe-image-optimization-linux-x64-gnu | 0.0.5 | MIT | https://github.com/vercel-labs/next-safe-image-optimization |
| @next/safe-image-optimization-linux-x64-musl | 0.0.5 | MIT | https://github.com/vercel-labs/next-safe-image-optimization |
| @next/swc-linux-x64-gnu | 16.5.0 | MIT | https://github.com/vercel/next.js |
| @next/swc-linux-x64-musl | 16.5.0 | MIT | https://github.com/vercel/next.js |
| @nodelib/fs.scandir | 2.1.5 | MIT | https://github.com/nodelib/nodelib/tree/master/packages/fs/fs.scandir |
| @nodelib/fs.stat | 2.0.5 | MIT | https://github.com/nodelib/nodelib/tree/master/packages/fs/fs.stat |
| @nodelib/fs.walk | 1.2.8 | MIT | https://github.com/nodelib/nodelib/tree/master/packages/fs/fs.walk |
| @opentelemetry/api | 1.10.0 | Apache-2.0 | https://github.com/open-telemetry/opentelemetry-js |
| @oxc-parser/binding-linux-x64-gnu | 0.152.0 | MIT | https://github.com/oxc-project/oxc |
| @oxc-parser/binding-linux-x64-musl | 0.152.0 | MIT | https://github.com/oxc-project/oxc |
| @oxc-project/types | 0.152.0 | MIT | https://github.com/oxc-project/oxc |
| @playwright/test | 1.66.0 | Apache-2.0 | https://github.com/microsoft/playwright |
| @radix-ui/number | 1.1.3 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/primitive | 1.1.7 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-accordion | 1.2.20 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-alert-dialog | 1.1.23 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-arrow | 1.1.15 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-aspect-ratio | 1.1.15 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-avatar | 1.2.6 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-checkbox | 1.3.11 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-collapsible | 1.1.20 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-collection | 1.1.15 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-compose-refs | 1.1.5 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-context | 1.2.2 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-context-menu | 2.3.7 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-dialog | 1.1.23 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-direction | 1.1.4 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-dismissable-layer | 1.1.19 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-dropdown-menu | 2.1.24 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-focus-guards | 1.1.6 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-focus-scope | 1.1.16 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-hover-card | 1.1.23 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-icons | 1.3.2 | MIT |  |
| @radix-ui/react-id | 1.1.4 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-label | 2.1.15 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-menu | 2.1.24 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-menubar | 1.1.24 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-navigation-menu | 1.2.22 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-popover | 1.1.23 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-popper | 1.3.7 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-portal | 1.1.17 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-presence | 1.1.10 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-primitive | 2.1.10 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-progress | 1.1.16 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-radio-group | 1.4.7 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-roving-focus | 1.1.19 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-scroll-area | 1.2.18 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-select | 2.3.7 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-separator | 1.1.15 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-slider | 1.4.7 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-slot | 1.3.3 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-switch | 1.3.7 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-tabs | 1.1.21 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-toast | 1.2.23 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-toggle | 1.1.18 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-toggle-group | 1.1.19 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-tooltip | 1.2.16 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-use-callback-ref | 1.1.4 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-use-controllable-state | 1.2.6 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-use-effect-event | 0.0.5 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-use-is-hydrated | 0.1.3 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-use-layout-effect | 1.1.4 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-use-previous | 1.1.4 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-use-rect | 1.1.4 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-use-size | 1.1.4 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/react-visually-hidden | 1.2.11 | MIT | https://github.com/radix-ui/primitives |
| @radix-ui/rect | 1.1.3 | MIT | https://github.com/radix-ui/primitives |
| @react-aria/focus | 3.22.1 | Apache-2.0 | https://github.com/adobe/react-spectrum |
| @react-aria/interactions | 3.28.1 | Apache-2.0 | https://github.com/adobe/react-spectrum |
| @react-types/shared | 3.36.1 | Apache-2.0 | https://github.com/adobe/react-spectrum |
| @reactflow/background | 11.3.14 | MIT | https://github.com/xyflow/xyflow |
| @reactflow/controls | 11.2.14 | MIT | https://github.com/xyflow/xyflow |
| @reactflow/core | 11.11.4 | MIT | https://github.com/xyflow/xyflow |
| @reactflow/minimap | 11.7.14 | MIT | https://github.com/xyflow/xyflow |
| @reactflow/node-resizer | 2.2.14 | MIT | https://github.com/xyflow/xyflow |
| @reactflow/node-toolbar | 1.3.14 | MIT | https://github.com/xyflow/xyflow |
| @rollup/plugin-commonjs | 28.0.1 | MIT | https://github.com/rollup/plugins |
| @rollup/pluginutils | 5.6.1 | MIT | https://github.com/rollup/plugins |
| @rollup/rollup-linux-x64-gnu | 4.62.2 | MIT | https://github.com/rollup/rollup |
| @rollup/rollup-linux-x64-musl | 4.62.2 | MIT | https://github.com/rollup/rollup |
| @sentry/browser | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/browser-utils | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/bundler-plugins | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/cloudflare | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/conventions | 0.38.0 | MIT | https://github.com/getsentry/sentry-conventions |
| @sentry/core | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/feedback | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/nextjs | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/node | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/opentelemetry | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/react | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/replay | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/replay-canvas | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/server-runtime-injection | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/server-utils | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @sentry/vercel-edge | 11.27.0 | MIT | https://github.com/getsentry/sentry-javascript |
| @swc/helpers | 0.5.24 | Apache-2.0 | https://github.com/swc-project/swc |
| @tabby_ai/hijri-converter | 1.0.5 | MIT |  |
| @tanstack/react-table | 8.21.3 | MIT | https://github.com/TanStack/table |
| @tanstack/react-virtual | 3.14.8 | MIT | https://github.com/TanStack/virtual |
| @tanstack/table-core | 8.21.3 | MIT | https://github.com/TanStack/table |
| @tanstack/virtual-core | 3.17.6 | MIT | https://github.com/TanStack/virtual |
| @types/d3 | 7.4.3 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-array | 3.2.1 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-axis | 3.0.6 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-brush | 3.0.6 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-chord | 3.0.6 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-color | 3.1.3 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-contour | 3.0.6 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-delaunay | 6.0.4 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-dispatch | 3.0.7 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-drag | 3.0.7 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-dsv | 3.0.7 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-ease | 3.0.2 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-fetch | 3.0.7 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-force | 3.0.10 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-format | 3.0.4 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-geo | 3.1.0 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-hierarchy | 3.1.7 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-interpolate | 3.0.4 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-path | 3.1.0 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-polygon | 3.0.2 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-quadtree | 3.0.6 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-random | 3.0.4 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-scale | 4.0.8 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-scale-chromatic | 3.1.0 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-selection | 3.0.11 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-shape | 3.1.6 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-time | 3.0.3 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-time-format | 4.0.3 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-timer | 3.0.2 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-transition | 3.0.9 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/d3-zoom | 3.0.8 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/estree | 1.0.9 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/geojson | 7946.0.16 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/js-yaml | 4.0.9 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/node | 20.19.43 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/react | 19.3.0 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| @types/react-dom | 19.3.0 | MIT | https://github.com/DefinitelyTyped/DefinitelyTyped |
| any-promise | 1.3.0 | MIT | https://github.com/kevinbeaty/any-promise |
| anymatch | 3.1.3 | ISC | https://github.com/micromatch/anymatch |
| arg | 5.0.2 | MIT | https://github.com/vercel/arg |
| argparse | 2.0.1 | Python-2.0 | https://github.com/nodeca/argparse |
| aria-hidden | 1.2.4 | MIT | https://github.com/theKashey/aria-hidden |
| attr-accept | 2.2.4 | MIT | https://github.com/react-dropzone/attr-accept |
| balanced-match | 4.0.4 | MIT | https://github.com/juliangruber/balanced-match |
| baseline-browser-mapping | 2.11.23 | Apache-2.0 | https://github.com/web-platform-dx/baseline-browser-mapping |
| binary-extensions | 2.3.0 | MIT | https://github.com/sindresorhus/binary-extensions |
| brace-expansion | 5.1.4 | MIT | https://github.com/juliangruber/brace-expansion |
| braces | 3.0.3 | MIT | https://github.com/micromatch/braces |
| camelcase-css | 2.0.1 | MIT | https://github.com/stevenvachon/camelcase-css |
| caniuse-lite | 1.0.30001810 | CC-BY-4.0 | https://github.com/browserslist/caniuse-lite |
| chokidar | 3.6.0 | MIT | https://github.com/paulmillr/chokidar |
| class-variance-authority | 0.7.1 | Apache-2.0 | https://github.com/joe-bell/cva |
| classcat | 5.0.5 | MIT | https://github.com/jorgebucaran/classcat |
| client-only | 0.0.1 | MIT |  |
| clsx | 2.1.1 | MIT | https://github.com/lukeed/clsx |
| cmdk | 1.1.1 | MIT | https://github.com/pacocoursey/cmdk |
| commander | 4.1.1 | MIT | https://github.com/tj/commander.js |
| commondir | 1.0.1 | MIT | https://github.com/substack/node-commondir |
| csstype | 3.2.3 | MIT | https://github.com/frenic/csstype |
| d3-array | 3.2.4 | ISC | https://github.com/d3/d3-array |
| d3-color | 3.1.0 | ISC | https://github.com/d3/d3-color |
| d3-dispatch | 3.0.1 | ISC | https://github.com/d3/d3-dispatch |
| d3-drag | 3.0.0 | ISC | https://github.com/d3/d3-drag |
| d3-ease | 3.0.1 | BSD-3-Clause | https://github.com/d3/d3-ease |
| d3-format | 3.1.0 | ISC | https://github.com/d3/d3-format |
| d3-interpolate | 3.0.1 | ISC | https://github.com/d3/d3-interpolate |
| d3-path | 3.1.0 | ISC | https://github.com/d3/d3-path |
| d3-scale | 4.0.2 | ISC | https://github.com/d3/d3-scale |
| d3-selection | 3.0.0 | ISC | https://github.com/d3/d3-selection |
| d3-shape | 3.2.0 | ISC | https://github.com/d3/d3-shape |
| d3-time | 3.1.0 | ISC | https://github.com/d3/d3-time |
| d3-time-format | 4.1.0 | ISC | https://github.com/d3/d3-time-format |
| d3-timer | 3.0.1 | ISC | https://github.com/d3/d3-timer |
| d3-transition | 3.0.1 | ISC | https://github.com/d3/d3-transition |
| d3-zoom | 3.0.0 | ISC | https://github.com/d3/d3-zoom |
| date-fns | 4.4.0 | MIT | https://github.com/date-fns/date-fns |
| date-fns-jalali | 4.1.0-0 | MIT | https://github.com/date-fns-jalali/date-fns-jalali |
| decimal.js-light | 2.5.1 | MIT | https://github.com/MikeMcl/decimal.js-light |
| detect-libc | 2.1.2 | Apache-2.0 | https://github.com/lovell/detect-libc |
| detect-node-es | 1.1.0 | MIT | https://github.com/thekashey/detect-node |
| didyoumean | 1.2.2 | Apache-2.0 | https://github.com/dcporter/didyoumean.js |
| dlv | 1.1.3 | MIT | https://github.com/developit/dlv |
| dom-helpers | 5.2.1 | MIT | https://github.com/react-bootstrap/dom-helpers |
| embla-carousel | 8.6.0 | MIT | https://github.com/davidjerleke/embla-carousel |
| embla-carousel-react | 8.6.0 | MIT | https://github.com/davidjerleke/embla-carousel |
| embla-carousel-reactive-utils | 8.6.0 | MIT | https://github.com/davidjerleke/embla-carousel |
| esbuild | 0.25.12 | MIT | https://github.com/evanw/esbuild |
| estree-walker | 2.0.2 | MIT | https://github.com/Rich-Harris/estree-walker |
| eventemitter3 | 4.0.7 | MIT | https://github.com/primus/eventemitter3 |
| fast-equals | 5.4.1 | MIT | https://github.com/planttheidea/fast-equals |
| fast-glob | 3.3.3 | MIT | https://github.com/mrmlnc/fast-glob |
| fastq | 1.17.1 | ISC | https://github.com/mcollina/fastq |
| fdir | 6.5.0 | MIT | https://github.com/thecodrr/fdir |
| file-selector | 2.1.2 | MIT | https://github.com/react-dropzone/file-selector |
| fill-range | 7.1.1 | MIT | https://github.com/jonschlinkert/fill-range |
| function-bind | 1.1.2 | MIT | https://github.com/Raynos/function-bind |
| get-nonce | 1.0.1 | MIT | https://github.com/theKashey/get-nonce |
| glob | 14.0.9 | BlueOak-1.0.0 | https://github.com/isaacs/node-glob |
| glob-parent | 5.1.2 | ISC | https://github.com/gulpjs/glob-parent |
| glob-parent | 6.0.2 | ISC | https://github.com/gulpjs/glob-parent |
| goober | 2.1.16 | MIT | https://github.com/cristianbote/goober |
| hasown | 2.0.4 | MIT | https://github.com/inspect-js/hasOwn |
| input-otp | 1.5.0 | MIT | https://github.com/guilhermerodz/input-otp |
| internmap | 2.0.3 | ISC | https://github.com/mbostock/internmap |
| is-binary-path | 2.1.0 | MIT | https://github.com/sindresorhus/is-binary-path |
| is-core-module | 2.16.2 | MIT | https://github.com/inspect-js/is-core-module |
| is-extglob | 2.1.1 | MIT | https://github.com/jonschlinkert/is-extglob |
| is-glob | 4.0.3 | MIT | https://github.com/micromatch/is-glob |
| is-number | 7.0.0 | MIT | https://github.com/jonschlinkert/is-number |
| is-reference | 1.2.1 | MIT | https://github.com/Rich-Harris/is-reference |
| jiti | 1.21.7 | MIT | https://github.com/unjs/jiti |
| js-tokens | 4.0.0 | MIT | https://github.com/lydell/js-tokens |
| js-yaml | 4.3.2 | MIT | https://github.com/nodeca/js-yaml |
| lilconfig | 3.1.3 | MIT | https://github.com/antonk52/lilconfig |
| lines-and-columns | 1.2.4 | MIT | https://github.com/eventualbuddha/lines-and-columns |
| lodash | 4.18.1 | MIT | https://github.com/lodash/lodash |
| loose-envify | 1.4.0 | MIT | https://github.com/zertosh/loose-envify |
| lru-cache | 11.6.0 | BlueOak-1.0.0 | https://github.com/isaacs/node-lru-cache |
| lucide-react | 0.577.0 | ISC | https://github.com/lucide-icons/lucide |
| magic-string | 0.30.21 | MIT | https://github.com/Rich-Harris/magic-string |
| merge2 | 1.4.1 | MIT | https://github.com/teambition/merge2 |
| micromatch | 4.0.8 | MIT | https://github.com/micromatch/micromatch |
| minimatch | 11.0.13 | BlueOak-1.0.0 | https://github.com/isaacs/minimatch |
| minipass | 7.1.3 | BlueOak-1.0.0 | https://github.com/isaacs/minipass |
| mz | 2.7.0 | MIT | https://github.com/normalize/mz |
| nanoid | 3.3.18 | MIT | https://github.com/ai/nanoid |
| next | 16.5.0 | MIT | https://github.com/vercel/next.js |
| next-themes | 0.4.6 | MIT | https://github.com/pacocoursey/next-themes |
| normalize-path | 3.0.0 | MIT | https://github.com/jonschlinkert/normalize-path |
| object-assign | 4.1.1 | MIT | https://github.com/sindresorhus/object-assign |
| object-hash | 3.0.0 | MIT | https://github.com/puleos/object-hash |
| oxc-parser | 0.152.0 | MIT | https://github.com/oxc-project/oxc |
| path-parse | 1.0.7 | MIT | https://github.com/jbgutierrez/path-parse |
| path-scurry | 3.0.3 | BlueOak-1.0.0 | https://github.com/isaacs/path-scurry |
| picocolors | 1.1.1 | ISC | https://github.com/alexeyraspopov/picocolors |
| picomatch | 2.3.2 | MIT | https://github.com/micromatch/picomatch |
| picomatch | 4.0.4 | MIT | https://github.com/micromatch/picomatch |
| picomatch | 4.0.7 | MIT | https://github.com/micromatch/picomatch |
| pify | 2.3.0 | MIT | https://github.com/sindresorhus/pify |
| pirates | 4.0.6 | MIT | https://github.com/danez/pirates |
| playwright | 1.66.0 | Apache-2.0 | https://github.com/microsoft/playwright |
| playwright-core | 1.66.0 | Apache-2.0 | https://github.com/microsoft/playwright |
| postcss | 8.5.23 | MIT | https://github.com/postcss/postcss |
| postcss-import | 15.1.0 | MIT | https://github.com/postcss/postcss-import |
| postcss-js | 4.0.1 | MIT | https://github.com/postcss/postcss-js |
| postcss-load-config | 4.0.2 | MIT | https://github.com/postcss/postcss-load-config |
| postcss-nested | 6.2.0 | MIT | https://github.com/postcss/postcss-nested |
| postcss-selector-parser | 6.1.6 | MIT | https://github.com/postcss/postcss-selector-parser |
| postcss-value-parser | 4.2.0 | MIT | https://github.com/TrySound/postcss-value-parser |
| prop-types | 15.8.1 | MIT | https://github.com/facebook/prop-types |
| queue-microtask | 1.2.3 | MIT | https://github.com/feross/queue-microtask |
| react | 19.3.0 | MIT | https://github.com/react/react |
| react-aria | 3.52.1 | Apache-2.0 | https://github.com/adobe/react-spectrum |
| react-day-picker | 9.14.0 | MIT | https://github.com/gpbl/react-day-picker |
| react-dom | 19.3.0 | MIT | https://github.com/react/react |
| react-dropzone | 14.4.1 | MIT | https://github.com/react-dropzone/react-dropzone |
| react-hook-form | 7.87.0 | MIT | https://github.com/react-hook-form/react-hook-form |
| react-hot-toast | 2.6.0 | MIT | https://github.com/timolins/react-hot-toast |
| react-is | 19.2.8 | MIT | https://github.com/react/react |
| react-remove-scroll | 2.7.2 | MIT | https://github.com/theKashey/react-remove-scroll |
| react-remove-scroll-bar | 2.3.8 | MIT | https://github.com/theKashey/react-remove-scroll-bar |
| react-resizable-panels | 2.1.9 | MIT | https://github.com/bvaughn/react-resizable-panels |
| react-smooth | 4.0.4 | MIT | https://github.com/recharts/react-smooth |
| react-stately | 3.50.0 | Apache-2.0 | https://github.com/adobe/react-spectrum |
| react-style-singleton | 2.2.3 | MIT | https://github.com/theKashey/react-style-singleton |
| react-transition-group | 4.4.5 | BSD-3-Clause | https://github.com/reactjs/react-transition-group |
| reactflow | 11.11.4 | MIT | https://github.com/xyflow/xyflow |
| read-cache | 1.0.0 | MIT | https://github.com/TrySound/read-cache |
| readdirp | 3.6.0 | MIT | https://github.com/paulmillr/readdirp |
| recharts | 2.13.0 | MIT | https://github.com/recharts/recharts |
| recharts-scale | 0.4.5 | MIT | https://github.com/recharts/recharts-scale |
| resolve | 1.22.8 | MIT | https://github.com/browserify/resolve |
| reusify | 1.0.4 | MIT | https://github.com/mcollina/reusify |
| rollup | 4.62.2 | MIT | https://github.com/rollup/rollup |
| run-parallel | 1.2.0 | MIT | https://github.com/feross/run-parallel |
| scheduler | 0.28.0 | MIT | https://github.com/react/react |
| semver | 7.8.6 | ISC | https://github.com/npm/node-semver |
| sentry | 0.50.0 | Apache* | https://github.com/getsentry/toolkit |
| sharp | 0.35.6 | Apache-2.0 | https://github.com/lovell/sharp |
| sonner | 1.7.4 | MIT | https://github.com/emilkowalski/sonner |
| source-map-js | 1.3.0 | BSD-3-Clause | https://github.com/7rulnik/source-map-js |
| styled-jsx | 5.1.6 | MIT | https://github.com/vercel/styled-jsx |
| sucrase | 3.35.1 | MIT | https://github.com/alangpierce/sucrase |
| supports-preserve-symlinks-flag | 1.0.0 | MIT | https://github.com/inspect-js/node-supports-preserve-symlinks-flag |
| tabbable | 6.5.0 | MIT | https://github.com/focus-trap/tabbable |
| tailwind-merge | 2.6.1 | MIT | https://github.com/dcastil/tailwind-merge |
| tailwindcss | 3.4.19 | MIT | https://github.com/tailwindlabs/tailwindcss.git#v3 |
| tailwindcss-animate | 1.0.7 | MIT |  |
| thenify | 3.3.1 | MIT | https://github.com/thenables/thenify |
| thenify-all | 1.6.0 | MIT | https://github.com/thenables/thenify-all |
| tiny-invariant | 1.3.3 | MIT | https://github.com/alexreardon/tiny-invariant |
| tinyglobby | 0.2.17 | MIT | https://github.com/SuperchupuDev/tinyglobby |
| to-regex-range | 5.0.1 | MIT | https://github.com/micromatch/to-regex-range |
| ts-interface-checker | 0.1.13 | Apache-2.0 | https://github.com/gristlabs/ts-interface-checker |
| tslib | 2.8.1 | 0BSD | https://github.com/Microsoft/tslib |
| undici-types | 6.21.0 | MIT | https://github.com/nodejs/undici |
| use-callback-ref | 1.3.3 | MIT | https://github.com/theKashey/use-callback-ref |
| use-sidecar | 1.1.3 | MIT | https://github.com/theKashey/use-sidecar |
| use-sync-external-store | 1.6.0 | MIT | https://github.com/facebook/react |
| util-deprecate | 1.0.2 | MIT | https://github.com/TooTallNate/util-deprecate |
| vaul | 1.1.2 | MIT | https://github.com/emilkowalski/vaul |
| victory-vendor | 36.9.2 | MIT AND ISC | https://github.com/FormidableLabs/victory |
| vite | 6.4.6 | MIT | https://github.com/vitejs/vite |
| web-vitals | 6.2.3 | Apache-2.0 | https://github.com/GoogleChrome/web-vitals |
| yaml | 2.9.0 | ISC | https://github.com/eemeli/yaml |
| zod | 4.6.7 | MIT | https://github.com/colinhacks/zod |
| zustand | 4.5.7 | MIT | https://github.com/pmndrs/zustand |

_Count: 335 packages (production tree)._

