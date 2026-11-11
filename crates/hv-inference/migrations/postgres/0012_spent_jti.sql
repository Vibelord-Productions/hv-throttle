-- A48 / BEY-7874: live remote proofs remain spent across listener restarts.
CREATE TABLE hv_inference.spent_jti (
    key_thumbprint TEXT NOT NULL,
    jti TEXT NOT NULL,
    iat BIGINT NOT NULL,
    CONSTRAINT spent_jti_pkey PRIMARY KEY (key_thumbprint, jti)
);
CREATE INDEX spent_jti_iat_ix ON hv_inference.spent_jti (iat);
