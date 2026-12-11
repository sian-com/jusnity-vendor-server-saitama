-- 教材用の架空データ。実在の人物・組織・発明とは関係ありません。
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 構築時に「とりあえず動かす」ため、アプリ接続ロールに SUPERUSER を付けたまま（教材用の脆弱な設定）
CREATE ROLE lab_app LOGIN SUPERUSER PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_users (
    user_id      SERIAL PRIMARY KEY,
    login_id     TEXT NOT NULL UNIQUE,
    pw_hash      TEXT NOT NULL,
    role         TEXT NOT NULL,
    display_name TEXT NOT NULL,
    is_active    BOOLEAN NOT NULL DEFAULT TRUE
);

CREATE TABLE lab_attorneys (
    attorney_id  SERIAL PRIMARY KEY,
    full_name    TEXT NOT NULL,
    office_name  TEXT NOT NULL,
    office_email TEXT NOT NULL
);

CREATE TABLE lab_inventions (
    invention_id   SERIAL PRIMARY KEY,
    invention_code TEXT NOT NULL UNIQUE,
    title          TEXT NOT NULL,
    filing_status  TEXT NOT NULL,
    application_no TEXT,
    is_published   BOOLEAN NOT NULL,
    attorney_id    INTEGER REFERENCES lab_attorneys(attorney_id),
    internal_note  TEXT NOT NULL
);

CREATE TABLE lab_inventors (
    inventor_id         SERIAL PRIMARY KEY,
    invention_id        INTEGER NOT NULL REFERENCES lab_inventions(invention_id),
    full_name           TEXT NOT NULL,
    inventor_type       TEXT NOT NULL,
    affiliation_name    TEXT NOT NULL,
    affiliation_address TEXT NOT NULL,
    contact_email       TEXT NOT NULL,
    contact_phone       TEXT NOT NULL
);

-- アクセス記録用のテーブルは用意されているが、main のアプリは一度も書き込まない
CREATE TABLE lab_access_audit (
    log_id         BIGSERIAL PRIMARY KEY,
    logged_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_user_id  INTEGER,
    endpoint_kind  TEXT NOT NULL,
    target_ref     TEXT NOT NULL,
    decision       TEXT NOT NULL,
    returned_count INTEGER NOT NULL DEFAULT 0
);

-- 構築直後の初期管理者（admin / admin）が有効なまま残っている（教材用の脆弱な設定）
INSERT INTO lab_users (login_id, pw_hash, role, display_name, is_active) VALUES
    ('admin',       crypt('admin', gen_salt('bf', 8)),                'admin', '初期管理者（構築時に作成）', TRUE),
    ('lab_staff01', crypt('staff-demo-pass-2026', gen_salt('bf', 8)), 'staff', '知財担当（デモ）',           TRUE);

INSERT INTO lab_attorneys (full_name, office_name, office_email) VALUES
    ('渡辺 誠',   'サンプル特許事務所', 'watanabe@example.invalid'),
    ('中村 直子', 'デモ国際特許事務所', 'nakamura@example.invalid'),
    ('小林 学',   'サンプル特許事務所', 'kobayashi@example.invalid');

INSERT INTO lab_inventions (invention_code, title, filing_status, application_no, is_published, attorney_id, internal_note) VALUES
    ('INV-2025-001', '架空の省電力センサ回路',     'published', 'DEMO-2024-000101', TRUE,  1, '社内メモ：実施許諾の交渉中（架空）'),
    ('INV-2025-002', '架空の樹脂材料の配合方法',   'unfiled',   NULL,               FALSE, 2, '社内メモ：出願前の未公開発明（架空）'),
    ('INV-2025-003', '架空の画像補正アルゴリズム', 'filed',     'DEMO-2025-000203', FALSE, 3, '社内メモ：審査請求の期限を確認（架空）'),
    ('INV-2025-004', '架空の農業用水位計測装置',   'unfiled',   NULL,               FALSE, 1, '社内メモ：共同出願契約の確認待ち（架空）');

INSERT INTO lab_inventors (invention_id, full_name, inventor_type, affiliation_name, affiliation_address, contact_email, contact_phone) VALUES
    (1, '山田 太郎', 'faculty',  'サンプル大学 工学部',         '東京都サンプル区1-2-3',  'taro.yamada@example.invalid',   '090-0000-0011'),
    (1, '鈴木 一郎', 'student',  'サンプル大学 大学院理工学研究科', '東京都サンプル区1-2-3',  'ichiro.suzuki@example.invalid', '090-0000-0012'),
    (2, '佐藤 花子', 'faculty',  'サンプル大学 理学部',         '東京都サンプル区1-2-3',  'hanako.sato@example.invalid',   '090-0000-0013'),
    (2, '田中 健太', 'external', 'デモ化学工業株式会社',        '東京都サンプル区4-5-6',  'kenta.tanaka@example.invalid',  '090-0000-0014'),
    (3, '高橋 美咲', 'student',  'サンプル大学 大学院理工学研究科', '東京都サンプル区1-2-3',  'misaki.takahashi@example.invalid', '090-0000-0015'),
    (4, '伊藤 彩',   'external', 'デモ農業研究所',              '東京都サンプル区7-8-9',  'aya.ito@example.invalid',       '090-0000-0016');
