<p align="center">
  <img src="assets/banner.png" alt="کاریز. آب، راهش را از زیر زمین پیدا می‌کند." width="100%">
</p>

<p align="center">
  <a href="https://github.com/lalash/kariz-lalash/actions/workflows/ci.yml"><img src="https://github.com/lalash/kariz-lalash/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/lalash/kariz-lalash/releases"><img src="https://img.shields.io/github/v/release/lalash/kariz-lalash?label=version&color=34d0c3" alt="آخرین نسخه"></a>
  <img src="https://img.shields.io/badge/rust-1.80%2B-e9c46a?logo=rust" alt="Rust 1.80+">
  <img src="https://img.shields.io/badge/platform-linux-12365e?logo=linux&logoColor=white" alt="Linux">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>فارسی</b> ·
  <a href="https://erfan-xray.github.io/Kariz/fa/">وب‌سایت</a> ·
  <a href="https://erfan-xray.github.io/Kariz/fa/docs/">مستندات</a> ·
  <a href="https://erfan-xray.github.io/Kariz/fa/try/">دموی زنده</a> ·
  <a href="docs/fa/CHANGELOG.md">تغییرات</a>
</p>

---

<div dir="rtl">

> **kariz-lalash** شاخه‌ای از [کاریز](https://github.com/Erfan-XRay/Kariz) ساختهٔ ErfanXRay است، با
> تانل‌های کرنلی (شبکه‌های خصوصی GRE، IPIP و FOU و فوروارد پورت در کرنل)، تقویت شبکه، BBR و tcpmux
> سریع‌تر روی مسیرهای دور و پرافت، و راه‌های بیشتر برای رسیدن agentها به پنل (کلادفلر، آروان یا پراکسی
> SOCKS5، با پشتیبان). نسخه‌هایش با کلید خودش امضا می‌شوند، پس نصب زیر و به‌روزرسانی‌ها از همین مخزن است.

**کاریز** نامش را از کاریزهای ایران گرفته: کانال‌هایی که زیر کویر کنده‌اند و آب را از دل کوه، از میان ردیفی از چاه‌ها، بی‌آن‌که به سطح زمین بیاید به آبادی می‌رسانند. این برنامه همین کار را برای ترافیک می‌کند. دو سرور را با یک تانل سریع و رمزنگاری‌شده به هم وصل می‌کند؛ کاربرها به **ورودی** (entry) وصل می‌شوند و کاریز ترافیک TCP و UDP‌شان را به **خروجی** (exit) می‌رساند، همان سروری که به مقصدهای واقعی دسترسی دارد.

</div>

```mermaid
flowchart LR
    U([Users]) -->|TCP / UDP| E[Entry]
    E <==>|"Kariz tunnel<br/>tcp · tcpmux · ws · wss · quic · kcp · paqet"| X[Exit]
    X --> T([Targets])
```

<div dir="rtl">

خود برنامه یک فایل کوچک به زبان Rust است (حدود ۸ مگابایت حافظه برای هر سمت و بدون garbage collector) و برای اداره‌اش یک پنل وب دارد: سرورها، تانل‌ها، نمودارها و لاگ‌ها، همه در مرورگر.

</div>

<p align="center">
  <img src="assets/screens/map-night-fa.png" alt="نقشهٔ پنل: سرورها چاه‌اند و تانل‌ها کانال، با ترافیک زنده" width="92%">
</p>

<table align="center">
  <tr>
    <td align="center" width="62%"><img src="assets/screens/tunnels-dawn-fa.png" alt="صفحهٔ تانل‌ها در تم روشن" width="100%"></td>
    <td align="center" width="26%"><img src="assets/screens/servers-phone-fa.png" alt="صفحهٔ سرورها روی گوشی" width="100%"></td>
  </tr>
</table>

<div dir="rtl">

## نصب

### پنل (سرور اصلی)

روی سروری که پنل رویش می‌رود، با کاربر root:

</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/lalash/kariz-lalash/main/scripts/kariz.sh) panel install
```

<div dir="rtl">

پردازندهٔ سرور را تشخیص می‌دهد (x86_64، aarch64 یا armv7)، آخرین نسخه را دانلود می‌کند، امضایش را بررسی می‌کند، پنل را نصب می‌کند و آدرس پنل و یک لینک ورود یک‌بارمصرف را نشان می‌دهد. بدون `panel install` منو باز می‌شود.

### agent (بقیهٔ سرورها)

در پنل: *سرورها*، *افزودن سرور*. انتخاب کنید سرور از چه راهی به پنل برسد (مستقیم، از طریق کلادفلر، آروان یا پراکسی) و دستوری را که نشان می‌دهد روی سرور جدید با root اجرا کنید. همین است، با کد خود آن سرور:

</div>

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/lalash/kariz-lalash/main/scripts/kariz.sh) --agent kz1_...
```

<div dir="rtl">

### بدون گیت‌هاب (سرورهای ایران)

اگر سرور به گیت‌هاب نمی‌رسد، نسخه را روی کامپیوتر خودتان از [Releases](https://github.com/lalash/kariz-lalash/releases/latest) دانلود کنید: سه فایل مخصوص پردازندهٔ سرور (روی سرور `uname -m` را بزنید)، مثلاً

</div>

```
kariz-v2.9.0-x86_64-linux.tar.gz
kariz-v2.9.0-x86_64-linux.tar.gz.sha256
kariz-v2.9.0-x86_64-linux.tar.gz.sig
```

<div dir="rtl">

آن‌ها را در `/root` سرور بگذارید و بعد:

</div>

```bash
cd /root && tar -xzf kariz-v2.9.0-x86_64-linux.tar.gz
bash kariz-v2.9.0-x86_64-linux/scripts/kariz.sh panel install       # پنل
bash kariz-v2.9.0-x86_64-linux/scripts/kariz.sh --agent kz1_...     # یا agent (کد از «افزودن سرور»)
```

<div dir="rtl">

چیزی دانلود نمی‌شود: اسکریپت بعد از بررسی امضا، از فایل کنارش نصب می‌کند. برای به‌روزرسانی، همین کار را با نسخهٔ جدید انجام دهید و `kariz.sh update` را بزنید. راهنمای کامل، با به‌روزرسانی، در [docs/fa/offline.md](docs/fa/offline.md) است.

### به‌روزرسانی

پنل خودش و agentهایش را از *تنظیمات*، *به‌روزرسانی* به‌روز می‌کند (سرورهایی که به گیت‌هاب نمی‌رسند نسخه را از خود پنل می‌گیرند). یا روی سرور: `kariz-manager update`.

## چه چیزی دارد

- **هفت ترنسپورت.** `tcp`، `tcpmux`، `ws` و `wss` (برای CDN و جایی که ترافیک باید شبیه HTTPS باشد)، `quic` و `kcp` روی UDP برای مسیرهای دور یا پراتلاف، و [`paqet`](docs/fa/paqet.md): KCP داخل بسته‌های خام TCP بدون دست‌دهی، برای مسیرهایی که UDP را می‌بندند ولی TCP را رد می‌کنند. `quic` را می‌شود بسته‌به‌بسته مهر و موم کرد تا برای شبکه‌ای که QUIC را فیلتر می‌کند شبیه QUIC نباشد. قواعد فایروالی که Paqet لازم دارد را خود کاریز می‌گذارد.
- **هر دو جهت.** خروجی می‌تواند به ورودی وصل شود (`reverse`) یا برعکس (`direct`)، با اتصال دوبارهٔ خودکار.
- **TCP و UDP.** WireGuard، DNS و بازی از آن رد می‌شوند. روی `kcp`، `paqet` و `quic` بستهٔ گم‌شده چیز دیگری را معطل نمی‌کند و برای بازی FEC و تکثیر اختیاری بسته هم هست.
- **پنلی که اشتباهش را خودش جمع می‌کند.** ویزارد تانل اول هر دو سرور را می‌سنجد و اگر جایی خطا شود هر دو را به حالت قبل برمی‌گرداند. نقشهٔ زنده، نمودار، لاگ، تست سرعت، پشتیبان‌گیری، شبکهٔ خصوصی و به‌روزرسانی هم همان‌جاست.
- **مصرف واقعی.** هر تانل و هر سرور مصرف امروز، این هفته، این ماه و کل خود را روی نمودار ساعتی، روزانه یا ماهانه (شمسی یا میلادی) نشان می‌دهد؛ از شمارنده‌های خود هسته، با هدرها و بازارسال‌ها، و جدا شده به دادهٔ کاربران و سربار. هر سرور می‌تواند سهمیهٔ ماهانه‌ای داشته باشد که پیش از تمام شدن هشدار می‌دهد.
- **اعلان در تلگرام.** رباتِ خودتان وقتی سروری آفلاین یا تانلی قطع شود (و وقتی برگردد) خبر می‌دهد و به `/status` با وضعیت همهٔ سرورها و تانل‌ها جواب می‌دهد. جایی که تلگرام بسته است از پروکسی یا از یک تانل رد می‌شود. [راه‌اندازی](https://erfan-xray.github.io/Kariz/fa/docs/telegram/).
- **انتشار امضاشده.** اسکریپت نصب، پنل و agentها پیش از اجرای هر چیزی از یک نسخه، امضایش را بررسی می‌کنند.

## مستندات

بقیهٔ مطالب در وب‌سایت است، به فارسی و انگلیسی:

| | |
|---|---|
| [شروع کار](https://erfan-xray.github.io/Kariz/fa/docs/getting-started/) | نصب، اولین تانل، systemd |
| [کار با پنل](https://erfan-xray.github.io/Kariz/fa/docs/using-the-panel/) · [تور راهنما](https://erfan-xray.github.io/Kariz/fa/docs/tour/) · [ویدیوی آموزشی](https://erfan-xray.github.io/Kariz/fa/docs/video/) | پنل، صفحه به صفحه، و در دو دقیقه ویدیو |
| [اسکریپت مدیر](https://erfan-xray.github.io/Kariz/fa/docs/manager/) | نصب، به‌روزرسانی، منو |
| [ترنسپورت‌ها](https://erfan-xray.github.io/Kariz/fa/docs/transports/) · [کدام یکی؟](https://erfan-xray.github.io/Kariz/fa/docs/how-it-works/) · [Paqet](https://erfan-xray.github.io/Kariz/fa/docs/paqet/) | انتخاب و تنظیم |
| [مرجع پیکربندی](https://erfan-xray.github.io/Kariz/fa/docs/configuration/) | همهٔ تنظیم‌ها با مقدار پیش‌فرض و محدوده |
| [UDP و بازی](https://erfan-xray.github.io/Kariz/fa/docs/udp-and-games/) · [CDN](https://erfan-xray.github.io/Kariz/fa/docs/cdn/) | راه‌اندازی‌های خاص |
| [عیب‌یابی](https://erfan-xray.github.io/Kariz/fa/docs/troubleshooting/) · [امنیت](https://erfan-xray.github.io/Kariz/fa/docs/security/) | وقتی چیزی درست کار نمی‌کند |
| [تغییرات](https://erfan-xray.github.io/Kariz/fa/docs/changelog/) | هر نسخه چه چیزی عوض شد |

همین صفحه‌ها فایل‌های Markdown پوشهٔ [`docs/fa/`](docs/fa/README.md) هستند (نسخهٔ انگلیسی: [`docs/`](docs/README.md)).

## ساخت از روی سورس

</div>

```bash
cargo build --release                         # target/release/kariz
cargo test                                    # اگر nginx نصب باشد تست‌های nginx هم اجرا می‌شوند
cargo build --release --no-default-features   # بدون quic و kcp
```

<div dir="rtl">

برنامهٔ وب پنل در `panel/web` است (`npm ci && npm run build`) و وب‌سایت در `site/`. طراحی و پروتکل در [docs/ROADMAP.md](docs/ROADMAP.md) شرح داده شده است.

## حمایت

کاریز را یک نفر می‌سازد و اجرایش روی سرورهای خودتان رایگان است. اگر به کارتان آمده و می‌خواهید ادامه پیدا کند، می‌توانید کمک مالی کنید؛ هیچ‌وقت لازم نیست. هر ارز را **فقط روی شبکه‌ای** بفرستید که کنارش نوشته شده: ارزی که روی شبکهٔ دیگری فرستاده شود برگردانده نمی‌شود. (همین مطلب در وب‌سایت هم هست: [فارسی](docs/fa/support.md) و [English](docs/support.md).)

</div>

| Coin | Network | Address |
|---|---|---|
| USDT | TRON (TRC20) | `TKM87mEXhUpEBzqvNxs1qjM4EddX6VMXmw` |
| Gram | TON | `UQDfjT-h4ENIrt_Sq5-zBy9TvhckniwSLCkS7zIVX4fVSaFw` |
| Bitcoin (BTC) | Bitcoin | `bc1qc4cgy5etuwj2375c5zqma7xmjtk59s5s49rfp5` |

<div dir="rtl">

ستاره دادن به مخزن، گزارش مشکل همراه با لاگ، و گفتن از کاریز به مدیران سرور دیگر هم به همان اندازه کمک می‌کند.

## مجوز

کاریز نرم‌افزار آزاد است و با مجوز **GNU Affero General Public License نسخهٔ ۳** منتشر می‌شود (فایل [LICENSE](LICENSE)؛ متن انگلیسی معتبر است). می‌توانید آن را اجرا کنید، بخوانید، تغییر دهید و پخش کنید. اگر نسخهٔ تغییریافته را پخش کنید یا آن را روی شبکه برای دیگران اجرا کنید، باید سورس کاملش را با همین مجوز در اختیارشان بگذارید. پروژه‌هایی که کاریز بر پایهٔ آن‌هاست در فایل [NOTICE](NOTICE) آمده‌اند.

<div dir="ltr">

Based on Kariz by ErfanXRay
https://github.com/Erfan-XRay/Kariz

Based on C-Tunnel by CIAUB
https://github.com/CIAUB/C-Tunnel

Based on BackPack by Amin Mohammadi (AminMGMT)
https://github.com/AminMGMT/BackPack

</div>

<p align="center"><sub>© ErfanXRay</sub></p>

</div>
