# Nassem Server

- `Server.java` : السيرفر (Java 17+، بدون مكتبات). تشغيل محلي: `java Server.java` ثم افتح http://localhost:8080
- `index.html`  : التطبيق (الذكاء الاصطناعي / لوحة القائد / ربط البرامج)

## متغيرات البيئة
| المتغير | الوظيفة |
|---|---|
| OPEN_ACCESS | `true` (الافتراضي) = دخول بدون كلمة سر، `false` = يطلب كلمة السر |
| ADMIN_PASSWORD | كلمة السر عند OPEN_ACCESS=false (الافتراضي nassem) |
| SECRET_KEY | مفتاح التشفير للملفات والتوكنات (اجعله طويلًا وسريًا واحتفظ بنسخة منه) |
| ANTHROPIC_API_KEY | مفتاح قسم الذكاء الاصطناعي |
| DATA_DIR | مكان التخزين (اربطه بقرص دائم Persistent Disk) |

## API للتطبيقات (بالتوكن)
- `POST /api/files?name=a.jpg&type=image/jpeg` (body = الملف) رفع
- `GET /api/files` قائمة، `GET /api/files/<id>` تحميل
- الهيدر: `X-Token: nsm_...`
