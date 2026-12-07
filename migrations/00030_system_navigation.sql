-- +goose Up
CREATE TABLE system_navigation (
    id smallint PRIMARY KEY CHECK (id = 1),
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    saved_manifest_version text NOT NULL DEFAULT '',
    items jsonb CHECK (jsonb_typeof(items) = 'array'),
    updated_at timestamptz NOT NULL DEFAULT now(),
    updated_by bigint REFERENCES users(id)
);
INSERT INTO system_navigation (id) VALUES (1);

-- +goose Down
DROP TABLE system_navigation;
