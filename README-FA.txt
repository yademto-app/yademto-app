پروژه اپلت «یادم تو را فراموش» برای Cloudflare Pages

ساختار:
- index.html
- functions/verify-eitaa.js

تنظیم ضروری:
در Cloudflare Pages > Settings > Variables and Secrets یک متغیر محرمانه (Secret) با نام
EITAA_BOT_TOKEN
بسازید و توکن ربات ایتا را فقط همان‌جا وارد کنید.

تابع در مسیر /verify-eitaa پاسخ می‌دهد و فقط POST را می‌پذیرد.
فایل index.html به همین مسیر درخواست می‌فرستد.

نکته:
اطلاعات برنامه در localStorage همین دستگاه ذخیره می‌شوند. تا زمان تأیید کامل نسخه جدید،
سایت Netlify قبلی را حذف نکنید.
