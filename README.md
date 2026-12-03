<div align="center">

# 🛡️ PrePush-ZeroLeak

**A blazing-fast, zero-dependency local secret & vulnerability scanner with interactive auto-remediation before you `git push`.**

[![Python 3.8+](https://img.shields.io/badge/Python-3.8%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-00C853?style=for-the-badge&logo=checkmarx&logoColor=white)](#)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Linux%20%7C%20macOS-555555?style=for-the-badge&logo=windows&logoColor=white)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-FF9800?style=for-the-badge)](LICENSE)
[![Release](https://img.shields.io/github/v/release/ASCTeam-prog/PrePush-ZeroLeak?style=for-the-badge&color=blueviolet)](../../releases)

**Language:** [🇬🇧 English](#-english-documentation) | [🇷🇺 Русский](#-русская-документация)

[Download Windows .exe](../../releases) • [Quick Start](#-quick-start) • [Detection Coverage](#-detection-coverage) • [CLI Reference](#%EF%B8%8F-cli-commands--options)

---

<img src="assets/1.png" alt="PrePush-ZeroLeak Console Demo" width="800">

</div>

---

## 🇬🇧 English Documentation

### 💡 Why PrePush-ZeroLeak?

Accidentally pushing an API key, Telegram bot token, or database password to a public GitHub repository happens in seconds—and bots scrape new commits almost immediately.

**PrePush-ZeroLeak** (`zeroleak`) is a single-file security guard built **100% on the Python 3 standard library**. Drop it into any folder, double-click it, or attach it to `git commit` to detect and sanitize leaks in milliseconds—with **zero setup** and **zero external packages**.

> [!TIP]
> **No Python installed?** Grab the standalone **`zeroleak.exe`** from the [Releases](../../releases) tab, drop it into your project folder, and double-click it.

### ✨ Key Features

- ⚡ **Zero External Dependencies:** Pure Python 3 standard library (`os`, `re`, `math`, `concurrent.futures`, `argparse`, `pathlib`). Works out of the box everywhere.
- 🪟 **Standalone Windows `.exe`:** Compiled single-file binary compatible with Windows 10 & 11 (`x64`) with custom icon and metadata.
- 🧹 **One-Key Interactive Auto-Sanitizer (`[y/N]`):** Replaces *only* the secret value inside quotes with `REDACTED_BY_ZEROLEAK`, keeping variable names, quotes, and code syntax intact.
- 🛡️ **Automatic `.gitignore` Protection:** Flags unignored `.env`, `*.pem`, `*.key`, and `*.pfx` files and adds them to `.gitignore` during cleanup without deleting your local files.
- 🧠 **Shannon Entropy Engine:** Filters out dummy placeholders (`changeme`, `your_api_key`, `12345678`) using information entropy math to eliminate false positives.
- 🔒 **Git Pre-Commit Hook (`--install-hook`):** Automatically blocks `git commit` whenever `CRITICAL` or `HIGH` leaks are detected.
- 🚀 **Multi-Threaded Speed:** Uses `ThreadPoolExecutor` to scan entire repositories in milliseconds while respecting `.gitignore` and skipping binaries.

### 🚀 Quick Start

#### 1️⃣ Windows Standalone Executable (Recommended)

1. Download **`zeroleak.exe`** from the **[Latest Release](../../releases/latest)**.
2. Copy `zeroleak.exe` into the root directory of the project you want to publish.
3. **Double-click `zeroleak.exe`** (or run it from CMD / PowerShell).
4. Review the masked findings and type `y` to automatically sanitize all leaks before pushing.

#### 2️⃣ Run from Source (Windows / Linux / macOS)

```bash
# Clone the repository
git clone https://github.com/ASCTeam-prog/PrePush-ZeroLeak.git
cd PrePush-ZeroLeak

# Scan the current folder
python zeroleak.py

# Scan a specific project path
python zeroleak.py /path/to/your/project
```

#### 3️⃣ Install as an Automatic Git Pre-Commit Hook

Protect your repository permanently so `git commit` automatically runs ZeroLeak and blocks accidental leaks:

```bash
python zeroleak.py --install-hook
```

### 🔍 Detection Coverage

| Category | Detected Patterns & Services | Severity |
| :--- | :--- | :---: |
| **AI & Cloud APIs** | Google / Gemini (`AIza...`), OpenAI (`sk-...`), Anthropic (`sk-ant-...`), AWS (`AKIA...` & Secret Keys), GitHub (`ghp_...`, `github_pat_...`), GitLab, Stripe (`sk_live_...`), HuggingFace (`hf_...`), Groq (`gsk_...`), DigitalOcean, SendGrid, npm, PyPI | `CRITICAL` |
| **Messaging & Bots** | Telegram Bot Tokens, Discord Bot Tokens & Webhooks, Slack API Tokens & Webhooks | `CRITICAL` / `HIGH` |
| **Databases** | PostgreSQL, MySQL, MariaDB, MongoDB (`mongodb+srv`), Redis, MSSQL connection URIs with credentials | `CRITICAL` |
| **Crypto & Auth** | RSA / OpenSSH / EC / PGP Private Key blocks, JWT tokens (`eyJ...`), hardcoded `Bearer` tokens | `CRITICAL` / `HIGH` |
| **Hardcoded Secrets** | `password`, `api_key`, `secret`, `access_token`, `db_pass`, `private_key` across Python, JS/TS, Go, PHP, Java, C#, Ruby, C++, SQL, YAML, JSON, `.env` | `HIGH` |
| **Misconfigurations** | Unignored `.env` / `.key` / `.pem` / `.pfx` files, `verify=False` (SSL bypass), `InsecureSkipVerify`, `DEBUG = True`, `0.0.0.0` binding, `eval()` / `exec()` | `CRITICAL` / `HIGH` / `MEDIUM` |

### 🧹 How Auto-Sanitization Works

When you answer **`y`** to the cleanup prompt (or pass `--fix`), ZeroLeak neutralizes secrets safely without breaking your code:

<table>
<tr>
<th>Before (Vulnerable)</th>
<th>After (Sanitized by ZeroLeak)</th>
</tr>
<tr>
<td>

```python
# config.py
GEMINI_API_KEY = "AIzaSyDummyLeakedKey123456789"
DB_URI = "postgresql://admin:s3cr3t@localhost:5432/db"
DEBUG = True
```

</td>
<td>

```python
# config.py
GEMINI_API_KEY = "REDACTED_BY_ZEROLEAK"
DB_URI = "REDACTED_BY_ZEROLEAK"
DEBUG = False
```

</td>
</tr>
</table>

> [!NOTE]
> Unignored `.env`, `.pem`, `.key`, and `.pfx` files are **never deleted or overwritten**—ZeroLeak appends them to `.gitignore` so your local environment keeps working while Git ignores them.

### 🛠️ CLI Commands & Options

```bash
zeroleak [path] [options]
```

| Command / Flag | Description |
| :--- | :--- |
| `zeroleak` | Scan current working directory with interactive `[y/N]` cleanup prompt. |
| `zeroleak ./my-app` | Scan a specific directory or single file. |
| `zeroleak --fix` | Automatically sanitize all detected leaks without prompting. |
| `zeroleak --no-prompt` | Scan only; skip the interactive cleanup prompt (useful in scripts). |
| `zeroleak --install-hook` | Install executable `.git/hooks/pre-commit` blocker. |
| `zeroleak --severity high` | Filter findings by minimum severity (`all`, `high`, `critical`). |
| `zeroleak --json` | Output structured JSON report for CI/CD pipelines. |
| `zeroleak --no-color` | Disable ANSI terminal colors. |

#### Inline Suppression

To ignore an intentional false positive on a specific line, add `# zeroleak:ignore` (or `// zeroleak:ignore`) on that line or the line directly above it:

```python
MOCK_KEY = "test_placeholder_key_for_unit_tests"  # zeroleak:ignore
```

<details>
<summary><b>🔨 Build Windows <code>.exe</code> from Source (Click to expand)</b></summary>

If you want to compile `zeroleak.exe` yourself using PyInstaller:

```bash
pip install --upgrade pyinstaller
pyinstaller --onefile --console --name zeroleak --icon=shield.ico --version-file=version_info.txt zeroleak.py
```

The standalone binary will be generated at `dist/zeroleak.exe`.

</details>

---
---

## 🇷🇺 Русская документация

### 💡 Зачем нужен PrePush-ZeroLeak?

Случайно залить API-ключ, токен Telegram-бота или пароль от базы данных в публичный репозиторий GitHub можно за секунду — а автоматические боты сканируют свежие коммиты практически мгновенно.

**PrePush-ZeroLeak** (`zeroleak`) — это автономный сканер безопасности в одном файле, написанный **полностью на стандартной библиотеке Python 3**. Закиньте его в любую папку проекта, запустите двойным кликом или повесьте на `git commit`, чтобы за миллисекунды найти и обезвредить утечки — **без установки сторонних библиотек и сложной настройки**.

> [!TIP]
> **Не установлен Python?** Скачайте готовый автономный файл **`zeroleak.exe`** из раздела [Releases](../../releases), положите его в папку с проектом и запустите двойным кликом.

### ✨ Ключевые возможности

- ⚡ **Ноль внешних зависимостей:** Использует только стандартную библиотеку Python 3 (`os`, `re`, `math`, `concurrent.futures`, `argparse`, `pathlib`). Работает «из коробки» на любой системе.
- 🪟 **Готовый `.exe` для Windows:** Автономный бинарный файл для Windows 10 и 11 (`x64`) со своей иконкой и метаданными.
- 🧹 **Интерактивная автоочистка одной кнопкой (`[y/N]`):** Аккуратно заменяет *только* само секретное значение внутри кавычек на `REDACTED_BY_ZEROLEAK`, сохраняя имена переменных, кавычки и синтаксис кода.
- 🛡️ **Автозащита через `.gitignore`:** Находит незаигноренные файлы `.env`, `*.pem`, `*.key` и `*.pfx` и при очистке автоматически добавляет их в `.gitignore`, не удаляя ваши локальные файлы с диска.
- 🧠 **Анализ энтропии Шеннона:** Отсеивает заглушки вроде `changeme`, `your_api_key` или `12345678` с помощью математического подсчета энтропии, сводя ложные срабатывания к минимуму.
- 🔒 **Git Pre-Commit хук (`--install-hook`):** Автоматически блокирует `git commit`, если в проекте обнаружены утечки уровня `CRITICAL` или `HIGH`.
- 🚀 **Многопоточная скорость:** Использует `ThreadPoolExecutor` для молниеносной проверки больших репозиториев с учетом правил `.gitignore` и пропуском бинарных файлов.

### 🚀 Быстрый старт

#### 1️⃣ Готовый `.exe` для Windows (рекомендуется)

1. Скачайте **`zeroleak.exe`** со страницы **[Latest Release](../../releases/latest)**.
2. Скопируйте `zeroleak.exe` в корневую папку проекта, который собираетесь загружать на GitHub.
3. **Запустите `zeroleak.exe` двойным кликом** (или через командную строку / PowerShell).
4. Изучите замаскированный отчет и нажмите `y`, чтобы программа автоматически очистила все найденные утечки перед публикацией.

#### 2️⃣ Запуск из исходного кода (Windows / Linux / macOS)

```bash
# Клонировать репозиторий
git clone https://github.com/ASCTeam-prog/PrePush-ZeroLeak.git
cd PrePush-ZeroLeak

# Проверить текущую папку
python zeroleak.py

# Проверить конкретный проект
python zeroleak.py /path/to/your/project
```

#### 3️⃣ Установка как автоматический Git Pre-Commit хук

Включите постоянную защиту репозитория, чтобы `git commit` сам запускал ZeroLeak и блокировал случайный слив ключей:

```bash
python zeroleak.py --install-hook
```

### 🔍 Что умеет находить сканер

| Категория | Примеры ключей и сервисов | Критичность |
| :--- | :--- | :---: |
| **ИИ и облачные API** | Google / Gemini (`AIza...`), OpenAI (`sk-...`), Anthropic (`sk-ant-...`), AWS (`AKIA...` и Secret Keys), GitHub (`ghp_...`, `github_pat_...`), GitLab, Stripe (`sk_live_...`), HuggingFace (`hf_...`), Groq (`gsk_...`), DigitalOcean, SendGrid, npm, PyPI | `CRITICAL` |
| **Мессенджеры и боты** | Токены Telegram-ботов, токены и вебхуки Discord, токены и вебхуки Slack | `CRITICAL` / `HIGH` |
| **Базы данных** | Строки подключения с паролями для PostgreSQL, MySQL, MariaDB, MongoDB (`mongodb+srv`), Redis, MSSQL | `CRITICAL` |
| **Криптография и токены** | Приватные ключи RSA / OpenSSH / EC / PGP, JWT-токены (`eyJ...`), захардкоженные `Bearer`-токены | `CRITICAL` / `HIGH` |
| **Секреты в коде** | Переменные `password`, `api_key`, `secret`, `access_token`, `db_pass`, `private_key` в Python, JS/TS, Go, PHP, Java, C#, Ruby, C++, SQL, YAML, JSON, `.env` | `HIGH` |
| **Ошибки конфигурации** | Незаигноренные файлы `.env` / `.key` / `.pem` / `.pfx`, `verify=False` (отключение SSL), `InsecureSkipVerify`, `DEBUG = True`, биндинг на `0.0.0.0`, вызовы `eval()` / `exec()` | `CRITICAL` / `HIGH` / `MEDIUM` |

### 🧹 Как работает автоочистка

Когда вы подтверждаете очистку клавишей **`y`** (или запускаете скрипт с флагом `--fix`), ZeroLeak безопасно обезвреживает секреты, не ломая структуру кода:

<table>
<tr>
<th>До очистки (Уязвимо)</th>
<th>После очистки (Обезврежено ZeroLeak)</th>
</tr>
<tr>
<td>

```python
# config.py
GEMINI_API_KEY = "AIzaSyDummyLeakedKey123456789"
DB_URI = "postgresql://admin:s3cr3t@localhost:5432/db"
DEBUG = True
```

</td>
<td>

```python
# config.py
GEMINI_API_KEY = "REDACTED_BY_ZEROLEAK"
DB_URI = "REDACTED_BY_ZEROLEAK"
DEBUG = False
```

</td>
</tr>
</table>

> [!NOTE]
> Незаигноренные файлы `.env`, `.pem`, `.key` и `.pfx` **никогда не удаляются и не перезаписываются** — ZeroLeak просто добавляет их в `.gitignore`, чтобы ваш локальный проект продолжал работать, а Git не загрузил их в сеть.

### 🛠️ Команды и флаги CLI

```bash
zeroleak [путь] [опции]
```

| Команда / Флаг | Описание |
| :--- | :--- |
| `zeroleak` | Просканировать текущую папку с интерактивным запросом `[y/N]` на очистку. |
| `zeroleak ./my-app` | Просканировать указанную папку или отдельный файл. |
| `zeroleak --fix` | Автоматически очистить все найденные утечки без подтверждения. |
| `zeroleak --no-prompt` | Только сканирование; пропустить интерактивный вопрос об очистке. |
| `zeroleak --install-hook` | Установить исполняемый хук `.git/hooks/pre-commit` для блокировки коммитов с утечками. |
| `zeroleak --severity high` | Фильтровать вывод по минимальной критичности (`all`, `high`, `critical`). |
| `zeroleak --json` | Вывести структурированный отчет в формате JSON (удобно для CI/CD). |
| `zeroleak --no-color` | Отключить цветной вывод ANSI в терминале. |

#### Игнорирование конкретной строки

Если нужно исключить тестовую строку из проверки, добавьте комментарий `# zeroleak:ignore` (или `// zeroleak:ignore`) в ту же строку или строкой выше:

```python
MOCK_KEY = "test_placeholder_key_for_unit_tests"  # zeroleak:ignore
```

<details>
<summary><b>🔨 Сборка Windows <code>.exe</code> из исходников (Нажмите, чтобы развернуть)</b></summary>

Если вы хотите самостоятельно скомпилировать `zeroleak.exe` через PyInstaller:

```bash
pip install --upgrade pyinstaller
pyinstaller --onefile --console --name zeroleak --icon=shield.ico --version-file=version_info.txt zeroleak.py
```

Готовый исполняемый файл появится по пути `dist/zeroleak.exe`.

</details>

---

## 📄 License / Лицензия

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

<div align="center">
  <sub>Built with ❤️ for developers who value security before <code>git push</code>.</sub>
</div>
