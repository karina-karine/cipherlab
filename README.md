# CipherLab

Веб-застосунок для шифрування текстів симетричними блоковими шифрами з можливістю переглянути проміжний стан після кожного раунду. Усі алгоритми реалізовані з нуля на Python без криптографічних бібліотек, тому кожен крок можна простежити в коді й в інтерфейсі.

Курсова робота, спеціальність F3 «Комп'ютерні науки».

| Алгоритм | Блок, біт | Ключ, біт | Раунди | Структура |
|----------|-----------|-----------|--------|-----------|
| AES | 128 | 128 / 192 / 256 | 10 / 12 / 14 | SP-мережа |
| Twofish | 128 | 128 / 192 / 256 | 16 | мережа Фейстеля |
| Camellia | 128 | 128 / 192 / 256 | 18 / 24 | мережа Фейстеля + FL/FL⁻¹ |
| SM4 | 128 | 128 | 32 | незбалансована мережа Фейстеля |
| FEAL-N / FEAL-NX | 64 | 64 / 128 | 4–32 | мережа Фейстеля |

FEAL додано як контрольний «слабкий» шифр: його функція раунду переводить різницю `80800000` у `02000000` з імовірністю 1, і це видно в розділі «Аналіз».

## Можливості

- шифрування і розшифрування тексту в режимах ECB, CBC, CTR (доповнення PKCS#7);
- ключ у hex або парольна фраза (PBKDF2-HMAC-SHA256);
- шифротекст у шістнадцятковому, Base64 і **двійковому** поданні; розшифрування приймає будь-яке з них;
- журнал раундів для обраного блоку: стан після кожного раунду, за бажанням також внутрішні кроки (SubBytes, ShiftRows, MixColumns для AES, FL/FL⁻¹ для Camellia, F-функція для Twofish і FEAL), кількість змінених бітів і бітова карта;
- лавинний ефект по раундах для всіх шифрів (зміна одного біта тексту або ключа);
- поширення вхідної різниці раундами (диференціальна поведінка);
- вимірювання швидкодії реалізацій.

## Скріншоти

| Шифрування | Двійкове подання |
|---|---|
| ![](docs/screenshots/01_encrypt_hex.png) | ![](docs/screenshots/02_encrypt_bin.png) |

| Проміжні стани AES | Бітова карта |
|---|---|
| ![](docs/screenshots/03_rounds_hex.png) | ![](docs/screenshots/04_rounds_grid.png) |

![Аналіз](docs/screenshots/05_analysis.png)

## Запуск

Потрібен Python 3.10 або новіший.

```bash
git clone https://github.com/<user>/cipherlab.git
cd cipherlab
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate
pip install -r requirements.txt
python run.py
```

Застосунок відкривається за адресою http://127.0.0.1:5000. Порт і адресу можна змінити змінними середовища `PORT` і `HOST`.

Тести:

```bash
python -m pytest
```

Тести перевіряють кожен алгоритм на офіційних векторах (FIPS 197, RFC 3713, специфікація Twofish, GB/T 32907-2016, вектор FEAL-8), порівнюють AES, Camellia і SM4 з OpenSSL через бібліотеку `cryptography` на випадкових даних, а також перевіряють режими, кодування й API.

## Використання як бібліотеки

```python
from cipherlab.ciphers import AES
from cipherlab.core import Trace

aes = AES(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
trace = Trace(detailed=False)
ct = aes.encrypt_block(bytes.fromhex("00112233445566778899aabbccddeeff"), trace)

for step in trace.rounds():
    print(step.round, step.state.hex())
```

## Структура

```
cipherlab/
  core.py          базовий клас BlockCipher, журнал Trace
  ciphers/         aes.py, twofish.py, camellia.py, sm4.py, feal.py
  modes.py         ECB, CBC, CTR, PKCS#7
  encoding.py      hex / Base64 / двійкове подання
  registry.py      реєстр алгоритмів, виведення ключа з пароля
  analysis.py      лавинний ефект, диференціали, швидкодія
web/
  app.py           Flask, REST API
  templates/       сторінка
  static/          app.js, style.css
tests/             pytest
docs/              API.md, скріншоти
```

Опис API: [docs/API.md](docs/API.md).

## Обмеження

Реалізації навчальні: вони не захищені від атак за часом виконання (табличні S-блоки) і працюють у сотні разів повільніше за OpenSSL. Для реальних даних слід використовувати перевірені бібліотеки й автентифіковані режими (наприклад, AES-GCM).
