---
name: linkvault-db-migration
description: Как безопасно изменить схему SQLite в LinkVault без потери данных. Используй, когда нужно добавить колонку или таблицу, изменить схему базы, "добавь поле в links", "новая таблица", "обнови базу", или когда после правки кода возникает ошибка "no such column".
---

# Миграция схемы базы данных

В проекте нет Alembic. Схема описана строкой `SCHEMA` в `app.py`, а функция `init()` выполняется при каждом запуске. Старая база на диске при этом не обновляется сама, поэтому изменения вносим в два места.

## Добавление колонки

1. **Новые базы.** Допиши колонку в `CREATE TABLE` внутри `SCHEMA`:

   ```sql
   CREATE TABLE IF NOT EXISTS links(
     ..., is_public INTEGER DEFAULT 0, created TEXT DEFAULT CURRENT_TIMESTAMP);
   ```

2. **Существующие базы.** В `init()` проверь наличие колонки и добавь её, если её нет:

   ```python
   def init():
       with sqlite3.connect(DB) as conn:
           conn.executescript(SCHEMA)
           cols = {r[1] for r in conn.execute("PRAGMA table_info(links)")}
           if "is_public" not in cols:
               conn.execute("ALTER TABLE links ADD COLUMN is_public INTEGER DEFAULT 0")
   ```

3. Для новой колонки обязательно задай `DEFAULT`, иначе `ALTER TABLE ... NOT NULL` в SQLite не сработает на непустой таблице.

## Добавление таблицы

Достаточно дописать `CREATE TABLE IF NOT EXISTS ...` в `SCHEMA`. Повторный запуск ничего не сломает.

## Ограничения SQLite

- `ALTER TABLE` умеет добавлять колонку и переименовывать, но не меняет тип и не удаляет ограничения. Для сложных изменений создай новую таблицу, перенеси данные через `INSERT ... SELECT` и переименуй.
- Перед рискованными изменениями копируй файл `linkvault.db`.

## Проверка

1. Запусти приложение на **старой** базе и убедись, что колонка появилась: `sqlite3 linkvault.db "PRAGMA table_info(links);"`.
2. Удали базу, запусти заново и убедись, что на чистой базе всё работает.
3. Обнови раздел «Схема базы данных» в `README.md`.
