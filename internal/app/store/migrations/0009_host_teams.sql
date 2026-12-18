ALTER TABLE hosts ADD COLUMN teams_json TEXT NOT NULL DEFAULT '[]';
UPDATE hosts SET teams_json = json_array(team) WHERE team <> '';
