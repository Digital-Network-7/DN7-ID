-- Hosted credentials always use DN7 ID markup and trusted color presets.
ALTER TABLE clients ADD COLUMN accent text NOT NULL DEFAULT 'blue'
    CHECK (accent IN ('blue', 'violet', 'teal'));
