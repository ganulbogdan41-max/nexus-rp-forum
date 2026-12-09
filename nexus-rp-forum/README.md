# NEXUS RP — Community Forum

Повноцінний форум на Node.js + Express + SQLite у темно-синьому/блакитному стилі NEXUS RP.

## Що працює
- Реєстрація та вхід (паролі зберігаються у вигляді bcrypt-хешів).
- Сесії, що зберігаються в SQLite.
- Категорії без розділів серверів.
- Створення тем та відповіді.
- Пошук тем, перегляд тем, статистика.
- Видалення власних тем/відповідей через API; адміністратор може модерувати.
- Стартовий адмін створюється через `ADMIN_USERNAME` та `ADMIN_PASSWORD`.

## Локальний запуск
Потрібен Node.js 20 або новіший.
1. Розпакуй архів.
2. У папці проєкту відкрий термінал.
3. Виконай `npm install`.
4. Створи `.env` на основі `.env.example` і задай довгий `SESSION_SECRET`, `ADMIN_USERNAME`, `ADMIN_PASSWORD`.
5. Виконай `npm start`.
6. Відкрий `http://localhost:3000`.

## Публікація через GitHub + Render
Репозиторій: `nexus-rp-forum`.
Завантажуй в GitHub вміст папки проєкту (не ZIP-файл усередину репозиторію).
На Render створи Web Service з цього репозиторію:
- Runtime: Node
- Build Command: `npm install`
- Start Command: `npm start`
- Додай Persistent Disk з mount path `/var/data`.
- Environment variables: `NODE_ENV=production`, `DATABASE_PATH=/var/data/nexus.sqlite`, `SESSION_SECRET` (довгий випадковий секрет), `ADMIN_USERNAME`, `ADMIN_PASSWORD`.
Файл `render.yaml` містить початкову конфігурацію. Не публікуй `.env` або паролі в GitHub.

## Важливо
Це готовий застосунок, але він не стає публічним автоматично після створення ZIP. Для реального онлайн-доступу потрібно завантажити проєкт у GitHub і розгорнути його на Render. Для постійного збереження акаунтів і тем потрібен Persistent Disk на Render. SSL/HTTPS надається хостингом.
