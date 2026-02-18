<?php

declare(strict_types=1);

function db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $storageDir = __DIR__ . '/storage';
    if (!is_dir($storageDir)) {
        mkdir($storageDir, 0777, true);
    }

    $pdo = new PDO('sqlite:' . $storageDir . '/ldo.sqlite');
    $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);

    migrate($pdo);
    seed($pdo);

    return $pdo;
}

function migrate(PDO $pdo): void
{
    $pdo->exec('CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL DEFAULT "user",
        is_verified INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS email_tokens (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        token TEXT NOT NULL,
        type TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS profiles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER UNIQUE NOT NULL,
        height REAL,
        weight REAL,
        age INTEGER,
        sex TEXT,
        goal TEXT,
        level TEXT,
        activity REAL DEFAULT 1.2,
        notifications_enabled INTEGER DEFAULT 1,
        updated_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS programs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        type TEXT NOT NULL,
        description TEXT,
        created_by INTEGER,
        created_at TEXT NOT NULL,
        FOREIGN KEY(created_by) REFERENCES users(id)
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS user_programs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        program_id INTEGER NOT NULL,
        assigned_at TEXT NOT NULL,
        UNIQUE(user_id, program_id),
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(program_id) REFERENCES programs(id)
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS exercises (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        program_id INTEGER NOT NULL,
        name TEXT NOT NULL,
        sets INTEGER,
        reps INTEGER,
        weight REAL,
        tips TEXT,
        FOREIGN KEY(program_id) REFERENCES programs(id)
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS workout_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        program_id INTEGER,
        exercise TEXT NOT NULL,
        sets INTEGER,
        reps INTEGER,
        weight REAL,
        comment TEXT,
        trained_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(program_id) REFERENCES programs(id)
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS progress_tracking (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        weight REAL,
        volume REAL,
        strength REAL,
        note TEXT,
        measured_at TEXT NOT NULL,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        title TEXT NOT NULL,
        topic TEXT NOT NULL,
        content TEXT NOT NULL,
        created_by INTEGER,
        created_at TEXT NOT NULL,
        FOREIGN KEY(created_by) REFERENCES users(id)
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS article_comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        article_id INTEGER NOT NULL,
        user_id INTEGER NOT NULL,
        comment TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY(article_id) REFERENCES articles(id),
        FOREIGN KEY(user_id) REFERENCES users(id)
    )');

    $pdo->exec('CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        message TEXT NOT NULL,
        created_at TEXT NOT NULL,
        is_read INTEGER DEFAULT 0,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )');
}

function seed(PDO $pdo): void
{
    $adminExists = $pdo->query("SELECT 1 FROM users WHERE role = 'admin' LIMIT 1")->fetchColumn();
    if (!$adminExists) {
        $stmt = $pdo->prepare('INSERT INTO users (username, email, password_hash, role, is_verified, created_at)
            VALUES (:username,:email,:hash,:role,:verified,:created_at)');
        $stmt->execute([
            ':username' => 'admin',
            ':email' => 'admin@ldo.local',
            ':hash' => password_hash('admin123', PASSWORD_DEFAULT),
            ':role' => 'admin',
            ':verified' => 1,
            ':created_at' => date('c'),
        ]);
    }

    $programCount = (int) $pdo->query('SELECT COUNT(*) FROM programs')->fetchColumn();
    if ($programCount === 0) {
        $programs = [
            ['Базовая сила', 'basic', 'Классическая программа для новичков.'],
            ['Сплит 4 дня', 'split', 'Разделение по мышечным группам.'],
            ['Full Body', 'full body', 'Тренировка всего тела 3 раза в неделю.'],
        ];
        $stmt = $pdo->prepare('INSERT INTO programs (title, type, description, created_at) VALUES (:title,:type,:description,:created_at)');
        foreach ($programs as $program) {
            $stmt->execute([
                ':title' => $program[0],
                ':type' => $program[1],
                ':description' => $program[2],
                ':created_at' => date('c'),
            ]);
        }

        $programIds = $pdo->query('SELECT id,title FROM programs')->fetchAll();
        $exerciseStmt = $pdo->prepare('INSERT INTO exercises (program_id, name, sets, reps, weight, tips) VALUES (:program_id,:name,:sets,:reps,:weight,:tips)');
        foreach ($programIds as $program) {
            $exerciseStmt->execute([':program_id' => $program['id'], ':name' => 'Приседания', ':sets' => 4, ':reps' => 8, ':weight' => 40, ':tips' => 'Держите спину ровно']);
            $exerciseStmt->execute([':program_id' => $program['id'], ':name' => 'Жим лежа', ':sets' => 4, ':reps' => 8, ':weight' => 35, ':tips' => 'Контролируйте движение']);
            $exerciseStmt->execute([':program_id' => $program['id'], ':name' => 'Тяга в наклоне', ':sets' => 3, ':reps' => 10, ':weight' => 30, ':tips' => 'Работайте лопатками']);
        }
    }

    $articleCount = (int) $pdo->query('SELECT COUNT(*) FROM articles')->fetchColumn();
    if ($articleCount === 0) {
        $stmt = $pdo->prepare('INSERT INTO articles (title, topic, content, created_at) VALUES (:title,:topic,:content,:created_at)');
        $articles = [
            ['Как начать тренироваться', 'тренировки', 'Начинайте с базовых упражнений и контролируйте технику.'],
            ['Баланс БЖУ', 'диета', 'Белки важны для восстановления, жиры для гормонов, углеводы для энергии.'],
            ['Мотивация на долгий срок', 'мотивация', 'Фокусируйтесь на дисциплине и маленьких шагах.'],
        ];
        foreach ($articles as $article) {
            $stmt->execute([
                ':title' => $article[0],
                ':topic' => $article[1],
                ':content' => $article[2],
                ':created_at' => date('c'),
            ]);
        }
    }
}
