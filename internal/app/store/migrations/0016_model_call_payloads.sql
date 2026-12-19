ALTER TABLE model_calls ADD COLUMN request_body TEXT NOT NULL DEFAULT '';
ALTER TABLE model_calls ADD COLUMN response_body TEXT NOT NULL DEFAULT '';
