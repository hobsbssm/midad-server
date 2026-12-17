# مداد — خادم الإشارة والترحيل · Midad Signaling & Relay Server

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/hobsbssm/midad-server)

خادم Node.js **بلا أي تبعيات npm** يربط بين هاتف «المضيف» (من يحتاج المساعدة) وهاتف
«المتحكم» (من يساعده) في تطبيق مداد للمساعدة عن بعد. بروتوكول WebSocket (RFC 6455)
مكتوب يدويًا فوق HTTP upgrade: مصافحة `Sec-WebSocket-Accept`، فك إطارات مقنّعة،
تجزئة (fragmentation)، ping/pong، وإطارات نصية وثنائية حتى 2MB.

**ترحيل فقط — لا تخزين أبدًا:** لا تُحفظ لقطات شاشة ولا صوت ولا ملفات ولا محتوى
حافظة. الصلاحيات التي يمنحها المضيف يفرضها الخادم نفسه، وأي شيء غير مسموح يُسقَط.

---

## النشر على Render (بنقرة واحدة)

1. اضغط زر **Deploy to Render** أعلاه، أو من لوحة Render: **New → Blueprint**
   ثم اختر هذا المستودع (`hobsbssm/midad-server`).
2. سيقرأ Render ملف `render.yaml` وينشئ خدمة ويب مجانية اسمها `midad-server`
   (منطقة فرانكفورت، أمر البدء `node server.js`، فحص الصحة `/health`).
3. اضغط **Apply / Deploy** وانتظر حتى تصبح الحالة **Live**.
4. عنوان الخدمة يكون بصيغة `https://midad-server.onrender.com` (قد تختلف اللاحقة
   إن كان الاسم محجوزًا — انسخ العنوان الفعلي من لوحة Render).
   في التطبيق استخدم نفس العنوان بصيغة WebSocket آمنة:
   `wss://midad-server.onrender.com`
5. تحقق سريع: افتح العنوان في المتصفح لترى صفحة مداد، وافتح `/health` لترى
   حالة الخادم وأعداد الجلسات والتدقيق (أعداد فقط، بلا أي بيانات شخصية).

> **ملاحظة الخطة المجانية:** خدمة Render المجانية تنام بعد فترة خمول، فأول اتصال
> بعد النوم قد يستغرق نحو دقيقة حتى تستيقظ. الاتصالات التالية فورية. التطبيق
> يجب أن يعرض «جارٍ الاتصال…» ويعيد المحاولة بصبر في أول مرة.

### نشر يدوي (بدون Blueprint)

New → Web Service → اربط المستودع، ثم: Runtime: **Node**،
Build Command: `npm install --omit=dev` (لا توجد تبعيات أصلًا)،
Start Command: `node server.js`، Plan: **Free**،
Health Check Path: `/health`.

## التشغيل محليًا والاختبار

```bash
node server.js          # يستمع على PORT أو 3000
node test.js            # اختبار شامل بعميل WebSocket خام، بلا تبعيات
```

## البروتوكول

اتصال WebSocket واحد لكل طرف، وجلسة واحدة لكل اتصال. الرسائل نصية JSON،
عدا الشاشة/الصوت/الملفات فهي إطارات ثنائية (انظر أسفل).

### إنشاء الجلسة والانضمام

| من | الرسالة | الرد |
|---|---|---|
| المضيف | `{t:"create", name, device}` | `{t:"created", code:"XXXX-XXXX", expiresAt}` |
| المتحكم | `{t:"join", code, name, device}` | للمضيف `{t:"request", name, device}` وللمتحكم `{t:"waiting"}` |
| المضيف | `{t:"approve", perms:{view,touch,files,voice,clipboard}}` | للطرفين `{t:"approved", perms, peer:{name,device}}` |
| المضيف | `{t:"reject"}` | للطرفين `{t:"rejected"}` |

- الكود عشوائي آمن (`crypto.randomInt`) من أبجدية بلا أحرف ملتبسة
  (لا `0/O` ولا `1/I/L`)، وينتهي بعد **15 دقيقة**: إن لم تتم الموافقة قبلها
  تُغلق الجلسة ويصل الطرفين `{t:"ended", reason:"expired"}`. الجلسة المعتمدة
  لا تُقطع بانتهاء الكود.
- `expiresAt` بصيغة ISO 8601. يُقبل الكود عند الانضمام بدون شرطة وبأحرف صغيرة.
- كود خاطئ/منتهٍ/مشغول ← `{t:"error", msg}` حيث `msg` واحدة من:
  `invalid_code`، `expired_code`، `session_busy`، `rate_limited`،
  `already_in_session`، `invalid_state`، `bad_json`.
- **حد المحاولات:** 10 محاولات انضمام فاشلة لكل IP في الدقيقة، ثم
  `rate_limited`.
- بعد الرفض يبقى المضيف منتظرًا على نفس الكود (يمكن إعادة الانضمام).
  انقطاع متحكم قبل الموافقة ← المضيف `{t:"peer_left"}` ويبقى منتظرًا.
  انقطاع أي طرف بعد الموافقة ← الآخر `{t:"peer_left"}` وتُغلق الجلسة.

### أثناء الجلسة

| الرسالة | الاتجاه | الشرط |
|---|---|---|
| `{t:"perms", perms}` | مضيف ← متحكم | تحديث صلاحيات (يُدمج مع الحالي ويُرحَّل كاملًا) |
| `{t:"pause", on}` | مضيف ← متحكم | أثناء الإيقاف تُسقَط إطارات الشاشة |
| `{t:"end"}` | أي طرف | الآخر يصله `{t:"ended"}` وتُغلق الجلسة |
| `{t:"gesture", …}` `{t:"nav", …}` `{t:"text", …}` | متحكم ← مضيف | صلاحية `touch` |
| `{t:"quality", profile}` | متحكم ← مضيف | دائمًا بعد الموافقة |
| `{t:"file_offer", id, name, size}` `file_accept` `file_reject` `file_done` | أي اتجاه | صلاحية `files` |
| `{t:"clipboard", text}` | أي اتجاه | صلاحية `clipboard` |

الحقول الإضافية في رسائل الأوامر تُرحَّل كما هي.

### الإطارات الثنائية

البايت الأول هو النوع، وبقية البايتات هي الحمولة:

| النوع | المحتوى | الاتجاه | الشرط |
|---|---|---|---|
| `1` | إطار شاشة JPEG | مضيف ← متحكم | `view` وغير موقوف |
| `2` | صوت PCM | أي اتجاه | `voice` |
| `3` | قطعة ملف: البايت الثاني `id` رقمي ثم البيانات | أي اتجاه | `files` |

أي إطار غير مسموح (صلاحية ناقصة، اتجاه خاطئ، قبل الموافقة، نوع مجهول) يُسقَط
بصمت. عند ازدحام مقبس المتحكم تُسقَط إطارات الشاشة/الصوت القديمة بدل تكديسها
في الذاكرة؛ قطع الملفات لا تُسقَط أبدًا. الحد الأقصى للرسالة الواحدة 2MB.

### نقاط HTTP

- `GET /` — صفحة هبوط بهوية مداد (ذهبي/أسود).
- `GET /health` — `{status, uptimeSec, connections, sessions:{waiting,pending,approved,total}, audit:{created,joined,approved,rejected,ended,expired,peer_left}}`
  أعداد فقط من سجل تدقيق بالذاكرة، بلا أسماء ولا أكواد ولا عناوين IP.

### متغيرات البيئة

| المتغير | الافتراضي | المعنى |
|---|---|---|
| `PORT` | `3000` | منفذ الاستماع (Render يضبطه تلقائيًا) |
| `CODE_TTL_MS` | `900000` (15 دقيقة) | عمر كود الانضمام — موجود أساسًا للاختبار |

### أمان وخصوصية

- لا دخول إلا بكود مؤقت + موافقة صريحة من المضيف، والصلاحيات تُفرض خادميًا.
- نبض WebSocket (ping كل 30 ثانية) لاكتشاف الانقطاعات الصامتة وإشعار الطرف
  الآخر بـ`peer_left` بدل التعليق.
- على Render يصل الاتصال عبر TLS (`wss://`) تلقائيًا.
- لا قاعدة بيانات ولا ملفات: كل شيء بالذاكرة ويختفي بإعادة التشغيل.

---

## English

Zero-dependency Node.js signaling & relay server for the **Midad** Android
remote-assistance app. WebSocket (RFC 6455) is implemented by hand over the
HTTP upgrade — handshake, masked-frame decoding, fragmentation, ping/pong,
text/binary frames up to 2 MB. **Relay only: screen frames, audio, files and
clipboard content are never stored.** Host-granted permissions are enforced
server-side; anything not allowed is dropped.

### Deploy on Render (one click)

1. Click **Deploy to Render** above, or in the Render dashboard choose
   **New → Blueprint** and pick this repo (`hobsbssm/midad-server`).
2. Render reads `render.yaml` and creates a free web service named
   `midad-server` (Frankfurt region, start `node server.js`,
   health check `/health`).
3. Click **Apply / Deploy** and wait for **Live**.
4. The service URL looks like `https://midad-server.onrender.com` (suffix may
   differ if the name is taken — copy the real URL from the dashboard).
   In the app use it as `wss://midad-server.onrender.com`.
5. Sanity check: open the URL for the Midad landing page, and `/health` for
   status plus session/audit **counts only** (no personal data).

> **Free-plan note:** Render free services sleep when idle; the first
> connection after sleep can take about a minute to wake. The app should
> show a patient "connecting…" state and retry.

Manual alternative: New → Web Service → connect the repo → Runtime **Node**,
Build `npm install --omit=dev` (there are no dependencies anyway),
Start `node server.js`, Plan **Free**, Health Check Path `/health`.

### Run & test locally

```bash
node server.js   # listens on $PORT or 3000
node test.js     # full end-to-end test with a raw WebSocket client
```

### Protocol summary

One WebSocket per party, one session per connection. JSON text messages,
except screen/audio/files which are binary frames.

- Host `{t:"create",name,device}` → `{t:"created",code:"XXXX-XXXX",expiresAt}`
  (cryptographically random code, unambiguous alphabet, 15-minute join
  window; an approved session is never cut off by the TTL).
- Controller `{t:"join",code,name,device}` → host gets
  `{t:"request",name,device}`, controller gets `{t:"waiting"}`.
  Wrong/expired/busy code → `{t:"error",msg}` with `msg` one of
  `invalid_code`, `expired_code`, `session_busy`, `rate_limited`
  (10 failed joins per IP per minute), `already_in_session`,
  `invalid_state`, `bad_json`.
- Host `{t:"approve",perms:{view,touch,files,voice,clipboard}}` → both get
  `{t:"approved",perms,peer:{name,device}}`; `{t:"reject"}` → both get
  `{t:"rejected"}` and the host keeps waiting on the same code.
- Host `{t:"perms",perms}` (merged, relayed in full) and `{t:"pause",on}`
  are relayed to the controller; while paused, screen frames are dropped.
- Either side `{t:"end"}` → peer gets `{t:"ended"}`, session closes.
  Disconnect → peer gets `{t:"peer_left"}` (a controller leaving before
  approval leaves the host waiting on the same code).
- Controller `{t:"gesture"|"nav"|"text",…}` relayed to host only with
  `touch`; `{t:"quality",profile}` always after approval.
  `file_offer/file_accept/file_reject/file_done` either way with `files`;
  `{t:"clipboard",text}` either way with `clipboard`.
- Binary frames: first byte is the type — `1` JPEG screen frame
  (host→controller, needs `view`, not paused), `2` PCM audio (either way,
  needs `voice`), `3` file chunk (second byte = numeric file id, needs
  `files`). Disallowed frames are dropped silently. Stale screen/audio
  frames are dropped under socket backpressure; file chunks never are.
  Max message size 2 MB.
- `GET /` landing page; `GET /health` status + session/audit counts only.
- Env: `PORT` (default 3000), `CODE_TTL_MS` (default 900000, mainly for tests).
