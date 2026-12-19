# NetPulse — نواة التحكم الاحترافي بالشبكة لآيفون (Rootless / Dopamine)

مشروع متكامل ومفتوح المصدر يجمع بين **محرك شبكة أصيل بلغة Rust + Darwin/XNU C Shim** و**تطبيق iOS أصيل بلغة SwiftUI بواجهة عربية** ولوحة ويب محلية، مصمم ليعمل بكفاءة عالية على **iPhone 13 Pro (iOS 16.5 — Dopamine Rootless)** دون اختناق للسرعة.

## المزايا المنفذة داخل الحزمة
1. **البروكسي الإجباري للعملاء (Strict Proxy + Explicit HTTP/SOCKS5):**
   - تحويل إجباري شفاف لعملاء نقطة الاتصال (`bridge100`) عبر `pfctl` داخل Anchor معزول (`netpulse`)، مع دعم بروكسي صريح `HTTP (10808)` و`SOCKS5 (10809)` و`Transparent (10800)`.
   - عزل أجهزة نقطة الاتصال (`Client Isolation`)، حظر `QUIC (UDP 443)` لإجبار المرور عبر TCP/Anti-DPI، وحظر تحديثات النظام والألعاب (`Metered Mode`).
2. **تخطي الفحص العميق (Anti-DPI) للآيفون والعملاء:**
   - تحليل `TLS ClientHello SNI` وتجزئة سجل TLS بدقة (`TLS Record Split` / `TLS Multi-Split` / `TCP Fragment` / `Aggressive`) بالإضافة إلى تجزئة ترويسة `HTTP Host`.
3. **تشكيل السرعة والـ Jitter الفردي لكل موقع أو IP:**
   - `TokenBucket` دقيق لكل اتصال (من **50 B/s** حتى **50 MB/s**)، ضبط `SO_RCVBUF` الديناميكي لمنع فشل التقييد المنخفض، ومولد `Jitter` منفصل للتحميل والرفع بأنماط (`Uniform`, `Gaussian`, `Burst`).
   - خيار **المحافظة الصارمة على الاتصال (Strict Keep-Alive)**، بالإضافة إلى تجميد (`Freeze`) أو قطع (`Kill`) أي اتصال حي فوراً.
4. **تعديل TTL و IPv6 + حماية NAT64:**
   - تخصيص `TTL` للآيفون ولعملاء الهوتسبوت بشكل مستقل، فحص تلقائي لشبكات `NAT64 / IPv6-only` (`ipv4only.arpa`) لمنع انقطاع الإنترنت، وخادم **Smart DNS محلي (`10553`)** مع كاش `Serve-Stale` وحذف سجلات `AAAA` عالمياً أو لكل نطاق.
5. **تحسين الأداء واختبار تنشيط السرعة (Trigger Speed Test):**
   - منع تباطؤ قفل الشاشة عبر `IOKit (IOPMAssertionCreateWithName)`، تفعيل `SO_NET_SERVICE_TYPE` (QoS)، `TCP_NODELAY`، واختبار تنشيط راديو 5G/LTE مع قياس سقف محرك NetPulse المحلي.
6. **أمان كامل وحماية من تعطل الشبكة:**
   - يبدأ بوضع **`Safe-Standby`** افتراضياً، مع **مؤقت أمان تلقائي (`Dead-Man's Switch` — 15 ثانية)** يتراجع عن أي تعديل غير مؤكد، و**فاحص تعارضات (`Config Linter`)**، وزر/أمر طوارئ فوري (`netpulse-ctl --reset`).

## البناء السحابي التلقائي (.deb جاهز لـ Sileo/Dopamine)
1. فك الضغط عن الملف وارفع المجلد إلى مستودع GitHub جديد.
2. افتح تبويب **Actions** وشغّل Workflow باسم **`Build NetPulse iOS Rootless (.deb)`**.
3. خلال دقائق سيعمل على `macos-14` لتجميع Rust (`aarch64-apple-ios`) + SwiftUI + التوقيع بـ `ldid` + إخراج حزمة `com.netpulse.ios_1.0.0_iphoneos-arm64.deb` ومجلد مستودع Sileo الجاهز في Artifacts.

## التثبيت على الآيفون (Dopamine Rootless)
```sh
dpkg -i com.netpulse.ios_1.0.0_iphoneos-arm64.deb
```
- افتح تطبيق **NetPulse** من الشاشة الرئيسية، أو افتح المتصفح على `http://127.0.0.1:8899`.
- لفحص قدرات النواة على جهازك:
```sh
/var/jb/usr/bin/netpulse-probe --bench
```
- لاستعادة الطوارئ في أي لحظة عبر SSH/Terminal:
```sh
/var/jb/usr/bin/netpulse-ctl --reset
```
