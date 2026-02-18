<?php

declare(strict_types=1);
session_start();
require_once __DIR__ . '/db.php';

$pdo = db();
$flash = [];

function currentUser(PDO $pdo): ?array
{
    if (!isset($_SESSION['user_id'])) {
        return null;
    }
    $stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');
    $stmt->execute([':id' => $_SESSION['user_id']]);
    return $stmt->fetch() ?: null;
}

function redirectTo(string $url): never
{
    header('Location: ' . $url);
    exit;
}

function requireAuth(PDO $pdo): array
{
    $user = currentUser($pdo);
    if (!$user) {
        redirectTo('?view=login');
    }
    return $user;
}

function isAdmin(array $user): bool
{
    return $user['role'] === 'admin';
}

function createToken(PDO $pdo, int $userId, string $type): string
{
    $token = bin2hex(random_bytes(16));
    $stmt = $pdo->prepare('INSERT INTO email_tokens (user_id, token, type, expires_at, created_at) VALUES (:user_id,:token,:type,:expires_at,:created_at)');
    $stmt->execute([
        ':user_id' => $userId,
        ':token' => $token,
        ':type' => $type,
        ':expires_at' => date('c', time() + 3600),
        ':created_at' => date('c'),
    ]);
    return $token;
}

function calcNutrition(array $profile): array
{
    $weight = (float)($profile['weight'] ?? 0);
    $height = (float)($profile['height'] ?? 0);
    $age = (int)($profile['age'] ?? 0);
    $sex = $profile['sex'] ?? 'male';
    $activity = (float)($profile['activity'] ?? 1.2);
    if ($weight <= 0 || $height <= 0 || $age <= 0) {
        return ['calories' => 0, 'protein' => 0, 'fat' => 0, 'carbs' => 0];
    }

    $bmr = $sex === 'female'
        ? 10 * $weight + 6.25 * $height - 5 * $age - 161
        : 10 * $weight + 6.25 * $height - 5 * $age + 5;

    $calories = $bmr * $activity;
    $goal = $profile['goal'] ?? 'maintain';
    if ($goal === 'cut') {
        $calories -= 350;
    } elseif ($goal === 'bulk') {
        $calories += 300;
    }

    $protein = $weight * 2;
    $fat = $weight * 0.9;
    $carbs = max(0, ($calories - ($protein * 4 + $fat * 9)) / 4);

    return [
        'calories' => round($calories),
        'protein' => round($protein),
        'fat' => round($fat),
        'carbs' => round($carbs),
    ];
}

$view = $_GET['view'] ?? 'dashboard';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = $_POST['action'] ?? '';

    if ($action === 'register') {
        $username = trim($_POST['username'] ?? '');
        $email = trim($_POST['email'] ?? '');
        $password = $_POST['password'] ?? '';

        if ($username && filter_var($email, FILTER_VALIDATE_EMAIL) && strlen($password) >= 6) {
            try {
                $stmt = $pdo->prepare('INSERT INTO users (username,email,password_hash,created_at) VALUES (:username,:email,:hash,:created_at)');
                $stmt->execute([
                    ':username' => $username,
                    ':email' => $email,
                    ':hash' => password_hash($password, PASSWORD_DEFAULT),
                    ':created_at' => date('c'),
                ]);
                $userId = (int)$pdo->lastInsertId();
                $token = createToken($pdo, $userId, 'verify');
                $_SESSION['flash'] = "Регистрация успешна. Токен подтверждения (вместо email): {$token}";
                redirectTo('?view=verify');
            } catch (Throwable $e) {
                $_SESSION['flash'] = 'Ошибка регистрации: логин или email уже занят.';
                redirectTo('?view=register');
            }
        } else {
            $_SESSION['flash'] = 'Проверьте корректность данных (пароль минимум 6 символов).';
            redirectTo('?view=register');
        }
    }

    if ($action === 'verify') {
        $token = trim($_POST['token'] ?? '');
        $stmt = $pdo->prepare('SELECT * FROM email_tokens WHERE token = :token AND type = "verify" ORDER BY id DESC LIMIT 1');
        $stmt->execute([':token' => $token]);
        $row = $stmt->fetch();
        if ($row && strtotime($row['expires_at']) > time()) {
            $pdo->prepare('UPDATE users SET is_verified = 1 WHERE id = :id')->execute([':id' => $row['user_id']]);
            $_SESSION['flash'] = 'Email подтвержден, можете входить.';
            redirectTo('?view=login');
        }
        $_SESSION['flash'] = 'Токен недействителен или истек.';
        redirectTo('?view=verify');
    }

    if ($action === 'login') {
        $login = trim($_POST['login'] ?? '');
        $password = $_POST['password'] ?? '';
        $stmt = $pdo->prepare('SELECT * FROM users WHERE email = :login OR username = :login LIMIT 1');
        $stmt->execute([':login' => $login]);
        $user = $stmt->fetch();
        if ($user && password_verify($password, $user['password_hash'])) {
            if (!$user['is_verified']) {
                $_SESSION['flash'] = 'Подтвердите email перед входом.';
                redirectTo('?view=verify');
            }
            $_SESSION['user_id'] = $user['id'];
            redirectTo('?view=dashboard');
        }
        $_SESSION['flash'] = 'Неверные учетные данные.';
        redirectTo('?view=login');
    }

    if ($action === 'request_reset') {
        $email = trim($_POST['email'] ?? '');
        $stmt = $pdo->prepare('SELECT * FROM users WHERE email = :email');
        $stmt->execute([':email' => $email]);
        $user = $stmt->fetch();
        if ($user) {
            $token = createToken($pdo, (int)$user['id'], 'reset');
            $_SESSION['flash'] = "Токен для сброса пароля (вместо email): {$token}";
        } else {
            $_SESSION['flash'] = 'Если email существует, токен отправлен.';
        }
        redirectTo('?view=reset');
    }

    if ($action === 'reset_password') {
        $token = trim($_POST['token'] ?? '');
        $newPassword = $_POST['password'] ?? '';
        $stmt = $pdo->prepare('SELECT * FROM email_tokens WHERE token = :token AND type = "reset" ORDER BY id DESC LIMIT 1');
        $stmt->execute([':token' => $token]);
        $row = $stmt->fetch();
        if ($row && strtotime($row['expires_at']) > time() && strlen($newPassword) >= 6) {
            $pdo->prepare('UPDATE users SET password_hash = :hash WHERE id = :id')->execute([
                ':hash' => password_hash($newPassword, PASSWORD_DEFAULT),
                ':id' => $row['user_id'],
            ]);
            $_SESSION['flash'] = 'Пароль обновлен.';
            redirectTo('?view=login');
        }
        $_SESSION['flash'] = 'Ошибка сброса пароля.';
        redirectTo('?view=reset');
    }

    if ($action === 'logout') {
        session_destroy();
        redirectTo('?view=login');
    }

    $user = currentUser($pdo);
    if ($user) {
        if ($action === 'save_profile') {
            $payload = [
                ':user_id' => $user['id'],
                ':height' => (float)($_POST['height'] ?? 0),
                ':weight' => (float)($_POST['weight'] ?? 0),
                ':age' => (int)($_POST['age'] ?? 0),
                ':sex' => $_POST['sex'] ?? 'male',
                ':goal' => $_POST['goal'] ?? 'maintain',
                ':level' => $_POST['level'] ?? 'beginner',
                ':activity' => (float)($_POST['activity'] ?? 1.2),
                ':notifications_enabled' => isset($_POST['notifications_enabled']) ? 1 : 0,
                ':updated_at' => date('c'),
            ];
            $stmt = $pdo->prepare('INSERT INTO profiles (user_id,height,weight,age,sex,goal,level,activity,notifications_enabled,updated_at)
             VALUES (:user_id,:height,:weight,:age,:sex,:goal,:level,:activity,:notifications_enabled,:updated_at)
             ON CONFLICT(user_id) DO UPDATE SET
              height=excluded.height,weight=excluded.weight,age=excluded.age,sex=excluded.sex,goal=excluded.goal,level=excluded.level,
              activity=excluded.activity,notifications_enabled=excluded.notifications_enabled,updated_at=excluded.updated_at');
            $stmt->execute($payload);
            $_SESSION['flash'] = 'Профиль обновлен.';
            redirectTo('?view=profile');
        }

        if ($action === 'assign_program') {
            $programId = (int)($_POST['program_id'] ?? 0);
            $stmt = $pdo->prepare('INSERT OR IGNORE INTO user_programs (user_id, program_id, assigned_at) VALUES (:user_id,:program_id,:assigned_at)');
            $stmt->execute([':user_id' => $user['id'], ':program_id' => $programId, ':assigned_at' => date('c')]);
            $_SESSION['flash'] = 'Программа привязана.';
            redirectTo('?view=programs');
        }

        if ($action === 'add_log') {
            $stmt = $pdo->prepare('INSERT INTO workout_logs (user_id,program_id,exercise,sets,reps,weight,comment,trained_at)
                VALUES (:user_id,:program_id,:exercise,:sets,:reps,:weight,:comment,:trained_at)');
            $stmt->execute([
                ':user_id' => $user['id'],
                ':program_id' => (int)($_POST['program_id'] ?? 0) ?: null,
                ':exercise' => trim($_POST['exercise'] ?? ''),
                ':sets' => (int)($_POST['sets'] ?? 0),
                ':reps' => (int)($_POST['reps'] ?? 0),
                ':weight' => (float)($_POST['weight'] ?? 0),
                ':comment' => trim($_POST['comment'] ?? ''),
                ':trained_at' => $_POST['trained_at'] ?? date('Y-m-d'),
            ]);

            $volume = (float)($_POST['sets'] ?? 0) * (float)($_POST['reps'] ?? 0) * (float)($_POST['weight'] ?? 0);
            $pdo->prepare('INSERT INTO progress_tracking (user_id, weight, volume, strength, note, measured_at)
                VALUES (:user_id,:weight,:volume,:strength,:note,:measured_at)')->execute([
                ':user_id' => $user['id'],
                ':weight' => null,
                ':volume' => $volume,
                ':strength' => (float)($_POST['weight'] ?? 0),
                ':note' => 'Автообновление из дневника',
                ':measured_at' => date('Y-m-d'),
            ]);

            $profile = $pdo->prepare('SELECT notifications_enabled FROM profiles WHERE user_id = :id');
            $profile->execute([':id' => $user['id']]);
            $notificationsEnabled = (int)($profile->fetchColumn() ?? 1);
            if ($notificationsEnabled) {
                $pdo->prepare('INSERT INTO notifications (user_id, message, created_at) VALUES (:user_id,:message,:created_at)')
                    ->execute([':user_id' => $user['id'], ':message' => 'Тренировка сохранена в дневник.', ':created_at' => date('c')]);
            }

            $_SESSION['flash'] = 'Запись дневника добавлена.';
            redirectTo('?view=diary');
        }

        if ($action === 'add_progress') {
            $pdo->prepare('INSERT INTO progress_tracking (user_id, weight, volume, strength, note, measured_at)
                VALUES (:user_id,:weight,:volume,:strength,:note,:measured_at)')->execute([
                ':user_id' => $user['id'],
                ':weight' => (float)($_POST['weight'] ?? 0),
                ':volume' => (float)($_POST['volume'] ?? 0),
                ':strength' => (float)($_POST['strength'] ?? 0),
                ':note' => trim($_POST['note'] ?? ''),
                ':measured_at' => $_POST['measured_at'] ?? date('Y-m-d'),
            ]);
            $_SESSION['flash'] = 'Прогресс добавлен.';
            redirectTo('?view=progress');
        }

        if ($action === 'add_comment') {
            $pdo->prepare('INSERT INTO article_comments (article_id,user_id,comment,created_at) VALUES (:article_id,:user_id,:comment,:created_at)')
                ->execute([
                    ':article_id' => (int)($_POST['article_id'] ?? 0),
                    ':user_id' => $user['id'],
                    ':comment' => trim($_POST['comment'] ?? ''),
                    ':created_at' => date('c'),
                ]);
            $_SESSION['flash'] = 'Комментарий добавлен.';
            redirectTo('?view=articles');
        }

        if (isAdmin($user)) {
            if ($action === 'admin_add_program') {
                $pdo->prepare('INSERT INTO programs (title,type,description,created_by,created_at) VALUES (:title,:type,:description,:created_by,:created_at)')
                    ->execute([
                        ':title' => trim($_POST['title'] ?? ''),
                        ':type' => trim($_POST['type'] ?? ''),
                        ':description' => trim($_POST['description'] ?? ''),
                        ':created_by' => $user['id'],
                        ':created_at' => date('c'),
                    ]);
                $_SESSION['flash'] = 'Программа добавлена.';
                redirectTo('?view=admin');
            }
            if ($action === 'admin_add_article') {
                $pdo->prepare('INSERT INTO articles (title,topic,content,created_by,created_at) VALUES (:title,:topic,:content,:created_by,:created_at)')
                    ->execute([
                        ':title' => trim($_POST['title'] ?? ''),
                        ':topic' => trim($_POST['topic'] ?? ''),
                        ':content' => trim($_POST['content'] ?? ''),
                        ':created_by' => $user['id'],
                        ':created_at' => date('c'),
                    ]);
                $_SESSION['flash'] = 'Статья добавлена.';
                redirectTo('?view=admin');
            }
            if ($action === 'admin_block_user') {
                $pdo->prepare('UPDATE users SET is_verified = 0 WHERE id = :id')->execute([':id' => (int)($_POST['user_id'] ?? 0)]);
                $_SESSION['flash'] = 'Пользователь заблокирован (доступ через подтверждение отключен).';
                redirectTo('?view=admin');
            }
            if ($action === 'admin_delete_user') {
                $pdo->prepare('DELETE FROM users WHERE id = :id AND role != "admin"')->execute([':id' => (int)($_POST['user_id'] ?? 0)]);
                $_SESSION['flash'] = 'Пользователь удален.';
                redirectTo('?view=admin');
            }
        }
    }
}

$user = currentUser($pdo);
$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

$profile = null;
$nutrition = ['calories' => 0, 'protein' => 0, 'fat' => 0, 'carbs' => 0];
if ($user) {
    $stmt = $pdo->prepare('SELECT * FROM profiles WHERE user_id = :id');
    $stmt->execute([':id' => $user['id']]);
    $profile = $stmt->fetch() ?: [];
    $nutrition = calcNutrition($profile);
}

function e(string $value): string { return htmlspecialchars($value, ENT_QUOTES, 'UTF-8'); }
?>
<!doctype html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LDO Fitness</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
<header>
    <h1>LDO Fitness</h1>
    <nav>
        <?php if ($user): ?>
            <a href="?view=dashboard">Главная</a>
            <a href="?view=profile">Профиль</a>
            <a href="?view=programs">Программы</a>
            <a href="?view=diary">Дневник</a>
            <a href="?view=nutrition">КБЖУ</a>
            <a href="?view=articles">Статьи</a>
            <a href="?view=progress">Прогресс</a>
            <a href="?view=notifications">Уведомления</a>
            <?php if (isAdmin($user)): ?><a href="?view=admin">Админ</a><?php endif; ?>
            <form method="post" class="inline-form"><input type="hidden" name="action" value="logout"><button>Выход</button></form>
        <?php else: ?>
            <a href="?view=login">Вход</a>
            <a href="?view=register">Регистрация</a>
            <a href="?view=verify">Подтверждение</a>
            <a href="?view=reset">Сброс пароля</a>
        <?php endif; ?>
    </nav>
</header>

<main>
    <?php if ($flash): ?><div class="flash"><?= e($flash) ?></div><?php endif; ?>

    <?php if (!$user && in_array($view, ['login', 'register', 'verify', 'reset'], true)): ?>
        <?php if ($view === 'login'): ?>
            <section class="card"><h2>Авторизация</h2>
                <form method="post"><input type="hidden" name="action" value="login">
                    <label>Email или логин<input name="login" required></label>
                    <label>Пароль<input type="password" name="password" required></label>
                    <button>Войти</button>
                </form>
            </section>
        <?php elseif ($view === 'register'): ?>
            <section class="card"><h2>Регистрация</h2>
                <form method="post"><input type="hidden" name="action" value="register">
                    <label>Логин<input name="username" required></label>
                    <label>Email<input type="email" name="email" required></label>
                    <label>Пароль<input type="password" name="password" minlength="6" required></label>
                    <button>Создать аккаунт</button>
                </form>
            </section>
        <?php elseif ($view === 'verify'): ?>
            <section class="card"><h2>Подтверждение email</h2>
                <form method="post"><input type="hidden" name="action" value="verify">
                    <label>Токен подтверждения<input name="token" required></label>
                    <button>Подтвердить</button>
                </form>
            </section>
        <?php else: ?>
            <section class="card"><h2>Восстановление пароля</h2>
                <form method="post" class="split"><input type="hidden" name="action" value="request_reset">
                    <label>Email<input type="email" name="email" required></label>
                    <button>Получить токен</button>
                </form>
                <form method="post"><input type="hidden" name="action" value="reset_password">
                    <label>Токен<input name="token" required></label>
                    <label>Новый пароль<input type="password" name="password" minlength="6" required></label>
                    <button>Сбросить пароль</button>
                </form>
            </section>
        <?php endif; ?>
    <?php elseif ($user): ?>
        <?php if ($view === 'dashboard'): ?>
            <section class="card">
                <h2>Добро пожаловать, <?= e($user['username']) ?>!</h2>
                <p>Роль: <strong><?= e($user['role']) ?></strong>.</p>
                <div class="stats">
                    <div><span>Ккал/день</span><strong><?= $nutrition['calories'] ?></strong></div>
                    <div><span>Белки</span><strong><?= $nutrition['protein'] ?> г</strong></div>
                    <div><span>Жиры</span><strong><?= $nutrition['fat'] ?> г</strong></div>
                    <div><span>Углеводы</span><strong><?= $nutrition['carbs'] ?> г</strong></div>
                </div>
                <p>Навигация: «Профиль», «Программы», «Дневник», «КБЖУ», «Статьи», «Прогресс».</p>
            </section>
        <?php elseif ($view === 'profile'): ?>
            <section class="card"><h2>Профиль пользователя</h2>
                <form method="post" class="grid-2"><input type="hidden" name="action" value="save_profile">
                    <label>Рост (см)<input type="number" step="0.1" name="height" value="<?= e((string)($profile['height'] ?? '')) ?>"></label>
                    <label>Вес (кг)<input type="number" step="0.1" name="weight" value="<?= e((string)($profile['weight'] ?? '')) ?>"></label>
                    <label>Возраст<input type="number" name="age" value="<?= e((string)($profile['age'] ?? '')) ?>"></label>
                    <label>Пол
                        <select name="sex"><option value="male">Мужской</option><option value="female" <?= (($profile['sex'] ?? '')==='female')?'selected':'' ?>>Женский</option></select>
                    </label>
                    <label>Цель
                        <select name="goal">
                            <option value="cut" <?= (($profile['goal'] ?? '')==='cut')?'selected':'' ?>>Похудение</option>
                            <option value="bulk" <?= (($profile['goal'] ?? '')==='bulk')?'selected':'' ?>>Набор массы</option>
                            <option value="maintain" <?= (($profile['goal'] ?? 'maintain')==='maintain')?'selected':'' ?>>Поддержание формы</option>
                        </select>
                    </label>
                    <label>Уровень
                        <select name="level">
                            <option value="beginner" <?= (($profile['level'] ?? '')==='beginner')?'selected':'' ?>>Начальный</option>
                            <option value="middle" <?= (($profile['level'] ?? '')==='middle')?'selected':'' ?>>Средний</option>
                            <option value="advanced" <?= (($profile['level'] ?? '')==='advanced')?'selected':'' ?>>Продвинутый</option>
                        </select>
                    </label>
                    <label>Активность
                        <select name="activity">
                            <option value="1.2">Низкая</option>
                            <option value="1.375" <?= (($profile['activity'] ?? '')==1.375)?'selected':'' ?>>Умеренная</option>
                            <option value="1.55" <?= (($profile['activity'] ?? '')==1.55)?'selected':'' ?>>Высокая</option>
                        </select>
                    </label>
                    <label class="checkbox"><input type="checkbox" name="notifications_enabled" <?= (($profile['notifications_enabled'] ?? 1)==1)?'checked':'' ?>>Включить уведомления</label>
                    <button>Сохранить</button>
                </form>
            </section>
        <?php elseif ($view === 'nutrition'): ?>
            <section class="card"><h2>КБЖУ-калькулятор</h2>
                <div class="stats">
                    <div><span>Калории</span><strong><?= $nutrition['calories'] ?></strong></div>
                    <div><span>Белки</span><strong><?= $nutrition['protein'] ?> г</strong></div>
                    <div><span>Жиры</span><strong><?= $nutrition['fat'] ?> г</strong></div>
                    <div><span>Углеводы</span><strong><?= $nutrition['carbs'] ?> г</strong></div>
                </div>
                <p>Показатели автоматически адаптируются при изменении профиля.</p>
            </section>
        <?php elseif ($view === 'programs'): ?>
            <?php
                $programs = $pdo->query('SELECT * FROM programs ORDER BY id DESC')->fetchAll();
                $assignedStmt = $pdo->prepare('SELECT program_id FROM user_programs WHERE user_id = :id');
                $assignedStmt->execute([':id' => $user['id']]);
                $assignedIds = array_map('intval', array_column($assignedStmt->fetchAll(), 'program_id'));
            ?>
            <section class="card"><h2>Тренировочные программы</h2>
                <?php foreach ($programs as $program): ?>
                    <article class="subcard">
                        <h3><?= e($program['title']) ?> (<?= e($program['type']) ?>)</h3>
                        <p><?= e((string)$program['description']) ?></p>
                        <form method="post" class="inline-form"><input type="hidden" name="action" value="assign_program"><input type="hidden" name="program_id" value="<?= (int)$program['id'] ?>"><button <?= in_array((int)$program['id'], $assignedIds, true) ? 'disabled' : '' ?>><?= in_array((int)$program['id'], $assignedIds, true) ? 'Выбрано' : 'Выбрать' ?></button></form>
                        <?php $ex = $pdo->prepare('SELECT * FROM exercises WHERE program_id = :id'); $ex->execute([':id' => $program['id']]); foreach ($ex->fetchAll() as $exercise): ?>
                            <div class="exercise">• <?= e($exercise['name']) ?> — <?= (int)$exercise['sets'] ?>x<?= (int)$exercise['reps'] ?>, <?= (float)$exercise['weight'] ?> кг. <em><?= e((string)$exercise['tips']) ?></em></div>
                        <?php endforeach; ?>
                    </article>
                <?php endforeach; ?>
            </section>
        <?php elseif ($view === 'diary'): ?>
            <?php
                $programs = $pdo->query('SELECT id,title FROM programs ORDER BY title')->fetchAll();
                $sort = $_GET['sort'] ?? 'trained_at';
                $allowed = ['trained_at', 'program_id'];
                if (!in_array($sort, $allowed, true)) { $sort = 'trained_at'; }
                $stmt = $pdo->prepare("SELECT wl.*, p.title AS program_title FROM workout_logs wl LEFT JOIN programs p ON p.id=wl.program_id WHERE wl.user_id = :id ORDER BY wl.$sort DESC");
                $stmt->execute([':id' => $user['id']]);
                $logs = $stmt->fetchAll();
            ?>
            <section class="card"><h2>Дневник тренировок</h2>
                <form method="post" class="grid-3"><input type="hidden" name="action" value="add_log">
                    <label>Программа<select name="program_id"><option value="">—</option><?php foreach ($programs as $program): ?><option value="<?= (int)$program['id'] ?>"><?= e($program['title']) ?></option><?php endforeach; ?></select></label>
                    <label>Упражнение<input name="exercise" required></label>
                    <label>Подходы<input type="number" name="sets" required></label>
                    <label>Повторения<input type="number" name="reps" required></label>
                    <label>Рабочий вес<input type="number" step="0.1" name="weight" required></label>
                    <label>Дата<input type="date" name="trained_at" value="<?= date('Y-m-d') ?>"></label>
                    <label class="full">Комментарий<textarea name="comment"></textarea></label>
                    <button>Добавить запись</button>
                </form>
                <div class="filters"><a href="?view=diary&sort=trained_at">Сортировать по дате</a> | <a href="?view=diary&sort=program_id">Сортировать по программе</a></div>
                <table><thead><tr><th>Дата</th><th>Программа</th><th>Упражнение</th><th>Сеты/повторы</th><th>Вес</th><th>Комментарий</th></tr></thead><tbody>
                <?php foreach ($logs as $log): ?><tr><td><?= e(substr((string)$log['trained_at'],0,10)) ?></td><td><?= e((string)($log['program_title'] ?: '-')) ?></td><td><?= e($log['exercise']) ?></td><td><?= (int)$log['sets'] ?>/<?= (int)$log['reps'] ?></td><td><?= (float)$log['weight'] ?></td><td><?= e((string)$log['comment']) ?></td></tr><?php endforeach; ?>
                </tbody></table>
            </section>
        <?php elseif ($view === 'progress'): ?>
            <?php
                $stmt = $pdo->prepare('SELECT * FROM progress_tracking WHERE user_id = :id ORDER BY measured_at ASC');
                $stmt->execute([':id' => $user['id']]);
                $items = $stmt->fetchAll();
            ?>
            <section class="card"><h2>Прогресс пользователя</h2>
                <form method="post" class="grid-3"><input type="hidden" name="action" value="add_progress">
                    <label>Вес (кг)<input type="number" step="0.1" name="weight"></label>
                    <label>Объем нагрузки<input type="number" step="0.1" name="volume"></label>
                    <label>Сила (рабочий вес)<input type="number" step="0.1" name="strength"></label>
                    <label>Дата<input type="date" name="measured_at" value="<?= date('Y-m-d') ?>"></label>
                    <label class="full">Цель/заметка<textarea name="note"></textarea></label>
                    <button>Сохранить</button>
                </form>
                <canvas id="progressChart" width="900" height="240" data-points='<?= e(json_encode($items, JSON_UNESCAPED_UNICODE)) ?>'></canvas>
                <table><thead><tr><th>Дата</th><th>Вес</th><th>Объем</th><th>Сила</th><th>Заметка</th></tr></thead><tbody>
                    <?php foreach ($items as $item): ?><tr><td><?= e(substr((string)$item['measured_at'],0,10)) ?></td><td><?= (float)$item['weight'] ?></td><td><?= (float)$item['volume'] ?></td><td><?= (float)$item['strength'] ?></td><td><?= e((string)$item['note']) ?></td></tr><?php endforeach; ?>
                </tbody></table>
            </section>
        <?php elseif ($view === 'articles'): ?>
            <?php
                $topic = $_GET['topic'] ?? '';
                $allowed = ['тренировки', 'диета', 'мотивация'];
                if ($topic && in_array($topic, $allowed, true)) {
                    $stmt = $pdo->prepare('SELECT * FROM articles WHERE topic = :topic ORDER BY id DESC');
                    $stmt->execute([':topic' => $topic]);
                    $articles = $stmt->fetchAll();
                } else {
                    $articles = $pdo->query('SELECT * FROM articles ORDER BY id DESC')->fetchAll();
                }
            ?>
            <section class="card"><h2>Статьи</h2>
                <div class="filters"><a href="?view=articles">Все</a> | <a href="?view=articles&topic=тренировки">Тренировки</a> | <a href="?view=articles&topic=диета">Диета</a> | <a href="?view=articles&topic=мотивация">Мотивация</a></div>
                <?php foreach ($articles as $article): ?>
                    <article class="subcard"><h3><?= e($article['title']) ?></h3><small><?= e($article['topic']) ?></small><p><?= e($article['content']) ?></p>
                        <form method="post" class="inline-form"><input type="hidden" name="action" value="add_comment"><input type="hidden" name="article_id" value="<?= (int)$article['id'] ?>"><input name="comment" placeholder="Комментарий"><button>Отправить</button></form>
                        <?php $c = $pdo->prepare('SELECT ac.*, u.username FROM article_comments ac JOIN users u ON u.id = ac.user_id WHERE article_id = :id ORDER BY ac.id DESC LIMIT 3'); $c->execute([':id' => $article['id']]); foreach ($c->fetchAll() as $comment): ?>
                            <p class="comment"><strong><?= e($comment['username']) ?>:</strong> <?= e($comment['comment']) ?></p>
                        <?php endforeach; ?>
                    </article>
                <?php endforeach; ?>
            </section>
        <?php elseif ($view === 'notifications'): ?>
            <?php
                $stmt = $pdo->prepare('SELECT * FROM notifications WHERE user_id = :id ORDER BY id DESC LIMIT 20');
                $stmt->execute([':id' => $user['id']]);
                $notifications = $stmt->fetchAll();
            ?>
            <section class="card"><h2>Уведомления</h2>
                <?php if (!$notifications): ?><p>Пока уведомлений нет.</p><?php endif; ?>
                <?php foreach ($notifications as $note): ?><div class="notification"><?= e($note['message']) ?> <small><?= e(substr((string)$note['created_at'],0,16)) ?></small></div><?php endforeach; ?>
            </section>
        <?php elseif ($view === 'admin' && isAdmin($user)): ?>
            <?php
                $users = $pdo->query('SELECT id,username,email,role,is_verified,created_at FROM users ORDER BY id DESC')->fetchAll();
                $programsCount = $pdo->query('SELECT COUNT(*) FROM programs')->fetchColumn();
                $logsCount = $pdo->query('SELECT COUNT(*) FROM workout_logs')->fetchColumn();
            ?>
            <section class="card"><h2>Административная панель</h2>
                <div class="stats"><div><span>Пользователи</span><strong><?= count($users) ?></strong></div><div><span>Программы</span><strong><?= (int)$programsCount ?></strong></div><div><span>Тренировки</span><strong><?= (int)$logsCount ?></strong></div></div>
                <h3>Управление пользователями</h3>
                <table><thead><tr><th>ID</th><th>Логин</th><th>Email</th><th>Роль</th><th>Статус</th><th>Действия</th></tr></thead><tbody>
                    <?php foreach ($users as $u): ?><tr><td><?= (int)$u['id'] ?></td><td><?= e($u['username']) ?></td><td><?= e($u['email']) ?></td><td><?= e($u['role']) ?></td><td><?= (int)$u['is_verified'] ? 'Активен' : 'Блокирован' ?></td><td>
                        <?php if ($u['role'] !== 'admin'): ?><form method="post" class="inline-form"><input type="hidden" name="action" value="admin_block_user"><input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>"><button>Блок</button></form>
                        <form method="post" class="inline-form"><input type="hidden" name="action" value="admin_delete_user"><input type="hidden" name="user_id" value="<?= (int)$u['id'] ?>"><button class="danger">Удалить</button></form><?php endif; ?></td></tr><?php endforeach; ?>
                </tbody></table>

                <h3>Добавить тренировочную программу</h3>
                <form method="post" class="grid-3"><input type="hidden" name="action" value="admin_add_program">
                    <label>Название<input name="title" required></label>
                    <label>Тип<input name="type" placeholder="split/full body" required></label>
                    <label class="full">Описание<textarea name="description"></textarea></label>
                    <button>Сохранить</button>
                </form>

                <h3>Добавить статью</h3>
                <form method="post" class="grid-3"><input type="hidden" name="action" value="admin_add_article">
                    <label>Заголовок<input name="title" required></label>
                    <label>Тема<input name="topic" placeholder="тренировки/диета" required></label>
                    <label class="full">Контент<textarea name="content" required></textarea></label>
                    <button>Опубликовать</button>
                </form>
            </section>
        <?php else: ?>
            <section class="card"><h2>Раздел не найден</h2></section>
        <?php endif; ?>
    <?php else: ?>
        <section class="card"><h2>Сначала войдите или зарегистрируйтесь</h2></section>
    <?php endif; ?>
</main>

<script src="app.js"></script>
</body>
</html>
