# poke

Автономный CLI на Rust для сквозной проверки веб-интерфейсов, API-контрактов, HTTP-доступа и манифестов Kubernetes.

Для работы не требуются Node.js и Playwright: браузерные проверки идут напрямую по Chrome DevTools Protocol (CDP), а встроенные инспекторы (`layout.js`, `chaos.js`, `axe.min.js`) скомпилированы внутрь бинарника. Статические и бэкенд-проверки (`contract`, `api`, `recon`) запускаются без браузера.

Подробная спецификация CLI, форматы отчетов и полный список правил описаны в [docs/CONTRACT.md](docs/CONTRACT.md). Карта модулей и символов находится в [docs/CODEMAP.md](docs/CODEMAP.md), правила работы с репозиторием описаны в [AGENTS.md](AGENTS.md).

## Подключение к репозиторию

1. Один раз скопируйте обертку из текущего стабильного выпуска в проект.

```sh
mkdir -p scripts
curl -fsSL https://raw.githubusercontent.com/ArtefactoO/poke/refs/tags/latest/wrapper/poke -o scripts/poke
chmod +x scripts/poke
```

Обертка сама скачивает бинарник нужной платформы (`aarch64-apple-darwin`, `x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`) в `~/.cache/poke/` и проверяет контрольную сумму по `SHA256SUMS.txt`.

По умолчанию обертка запускает версию, закрепленную в скачанной копии. Явный тег позволяет выбрать другую фиксированную версию. В режиме `POKE_VERSION=latest` обертка при каждом вызове узнает текущий стабильный выпуск на GitHub и использует кеш этого тега. Поэтому даже с заполненным кешем этот режим требует доступа к GitHub.

```sh
POKE_VERSION=latest ./scripts/poke --version
POKE_VERSION=v0.3.0 ./scripts/poke --version
```

2. Проверьте окружение и при необходимости сгенерируйте стартовый `poke.toml`:

```sh
./scripts/poke doctor
./scripts/poke init --url http://127.0.0.1:4199 --out poke.toml
```

`doctor` и браузерные команды ищут локальный Chrome, Chromium или `chrome-headless-shell` в одном порядке: `--chrome <path>`, `POKE_CHROME`, `CHROME_BIN`, `CHROME`, затем автопоиск. Пустые переменные пропускаются. Если выбранный явно путь отсутствует, команда сообщает об ошибке.

Для `recon --context` требуется `kubectl`, для `recon --chart` нужен Helm. Путь к Helm можно задать через `POKE_HELM`.

## Основные команды

| Команда | Что проверяет | Требует Chromium |
|---|---|---|
| `poke scan --config poke.toml --out out` | Полный профиль `run` и карта из тех же посещений | Да |
| `poke run --config poke.toml --out out` | Полный UI-аудит (`layout` + `chaos` + `axe` + `sheet.html` + метрики бандлов) | Да |
| `poke layout --config poke.toml --out out` | Геометрия, переполнения, обрезки, тулбары, CSS-слои, перекрытия, `axe` | Да |
| `poke chaos --config poke.toml --out out` | Ошибки 503/401/500, гонки фильтров, дубли тостов, touch-утечки, фокус при ресайзе | Да |
| `poke map --config poke.toml --out out --svg out/uimap.svg` | Карта экранов `UIMAP.md`, `uimap.json` и векторная схема `uimap.svg` | Да |
| `poke map --report out/report.json --out map` | Собирает карту из завершённого отчёта `scan` | Нет |
| `poke explore --url <url> --out out` | Read-only обход экранов и вкладок в пределах одного origin без мутаций | Да |
| `poke baseline --report out/report.json --out baseline.json` | Снимок эталонных метрик, чанков и правил для контроля регрессий | Нет |
| `poke diff --base before --head after --out diff` | Сравнение снимков, DOM и находок двух прогонов | Нет |
| `poke diff --baseline baseline.json --head out --out diff` | Регрессии метрик, бандлов и покрытия относительно baseline | Нет |
| `poke summary --report out/report.json` | Краткая сводка сохраненного браузерного отчета или сравнения `diff --base` | Нет |
| `poke contract --config poke.toml --out out` | Статическая сверка OpenAPI, Go-роутера, списка маршрутов JSON, TS mock, `ApiReference` и `uimap.json` | Нет |
| `poke api --config poke.toml --out out` | Матрица RBAC, заголовки безопасности, cookies и опциональные write-проверки (`--allow-writes`) | Нет |
| `poke recon --chart deploy/chart --out out` | Аудит Kubernetes по Helm chart, манифестам (`--from-dir`) или кластеру (`--context`) | Нет |
| `poke doctor [--config poke.toml] [--json]` | Проверка браузера, `kubectl`, Helm, схемы конфига, сроков `[[ignore]]` и путей к файлам | Нет |

Коды возврата: `0` при отсутствии ошибок, `1` при наличии ошибок в отчете или просроченных исключений `[[ignore]]`, `2` при ошибке входных данных, падении браузера или нуле проверенных страниц.

В `diff --base` изменения находок определяются только на общих экранах с теми же маршрутом, размером окна и темой. Если у того же контрола и перекрывающего элемента изменилась величина перекрытия или положение центра, это одна открытая находка в `changed_findings`. При неоднозначном совпадении сравнение сохраняет все наблюдения. Находки с экранов, проверенных только в одном прогоне, выводятся отдельно для каждого отчета. Код `0` означает, что во втором отчете нет ошибок. Покрытие при этом может отличаться.

```sh
poke summary --report out/report.json
poke summary --report diff/diff.json
```

Сводка показывает счетчики, группы находок, примеры и путь к полному JSON. Она читает только указанный файл. Код `0` означает, что файл прочитан и сводка сформирована. Ошибки аудита и пробелы покрытия указаны в тексте.

## Аудит и карта за один прогон

```sh
poke scan --config poke.toml --out out --svg out/uimap.svg
poke map --report out/report.json --out exported --svg exported/uimap.svg
```

`scan` записывает `report.json`, `sheet.html`, снимки, `uimap.json` и `UIMAP.md`. Оба вызова создают SVG, когда указан `--svg`. Карта содержит результаты полного профиля `run`, включая находки интерактивных проверок и chaos. Ссылки для карты считываются в начальном документе каждого маршрута из конфига. Аудит по ним не переходит.

Экспорт карты проверяет состав визитов и читает завершённый отчёт с измерениями навигации и работает без Chromium, сервера и конфига. Отчёт и снимки подходят для `summary`, `sheet`, `baseline` и `diff`, карта подходит для `contract --uimap`. Все производные описывают один снимок состояния на момент аудита. Подробности о повторном использовании каталога приведены в [контракте](docs/CONTRACT.md#combined-scan-and-offline-map).

## Настройки проекта

`map` проверяет все сочетания `viewports` и `themes` из конфига в заданном порядке, как `run`. По умолчанию используются `1440x900` и `360x800` с темой `dark`.

Укажите `extra_inspectors = ["checks/layout.js"]` в начале `poke.toml`, чтобы запускать свои JS-проверки после встроенного layout-инспектора в `layout` и `run`. Пути считаются от каталога конфига. Подключайте только скрипты, которым доверяете. Формат результатов и пример есть в [спецификации](docs/CONTRACT.md#3-poketoml-schema).

Чтобы проверить появление и исчезновение SaveBar без перезагрузки, задайте в `[[routes]]` селекторы `savebar_trigger` и `savebar_revert_trigger`. В `layout` и `run` результат каждого этапа попадёт в `report.json`. [Пример конфигурации](docs/CONTRACT.md#3-poketoml-schema)

Если бэкенд экспортирует маршруты в JSON, передайте файл через `poke contract --routes-json routes.json --out out` или задайте `routes_json` в секции `[contract]`. При совместном использовании с Go-роутером маршруты объединяются.

Для сверки с независимо собранным списком маршрутов mock передайте `--mock-routes-json mock-routes.json` или задайте `mock_routes_json` в секции `[contract]`. При сложной диспетчеризации такой список позволяет проверить обе стороны сверки по фактическим маршрутам. [Формат и правила сверки](docs/CONTRACT.md#7-api-contract-analysis)

Для Helm можно передать несколько файлов `-f` и переопределений `--set`. В отчеты попадают имя релиза и пути к файлам values. Поля данных `Secret`, аннотации и значения `--set` исключаются.

```sh
poke recon --chart deploy/chart -f deploy/values.yaml --namespace staging --out out
```

## Интеграция с CI и Git-хуками

Команды `scan`, `run`, `layout`, `chaos`, `contract`, `api` и `recon` поддерживают флаги CI-вывода с автоматическим маскированием секретов:

- `--annotations github` печатает аннотации `::error` и `::warning` в stdout.
- `--gitlab-codequality <path>` записывает отчет GitLab Code Quality с детерминированным SHA-256 fingerprint.

Типовое разделение в проекте:

- В `pre-commit`: быстрый `poke contract --config poke.toml --out .tmp/contract` без запуска браузера.
- В CI / PR: `poke run`, `poke diff --baseline`, `poke contract` и `poke api`.

## Сборка и тестирование из исходников

```sh
./scripts/peek sync
./scripts/peek check
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
POKE_TEST_CHROME=/path/to/chrome cargo test --test browser_regressions -- --ignored --test-threads=2
cargo build --release
```

Для одноразовой настройки merge-драйвера карты кода в локальном клоне выполните:

```sh
git config merge.peek-codemap.driver './scripts/peek merge-codemap %O %A %B'
```
