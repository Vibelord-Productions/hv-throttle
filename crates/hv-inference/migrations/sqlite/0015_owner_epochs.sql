-- PROVISIONAL 0015: owner epoch for rollback fencing. Integrate renumbers this pair at composition.
-- The one row starts at the first epoch. Each writer take moves it forward.
CREATE TABLE hv_inference_owner_epochs (
    singleton INTEGER NOT NULL
        CONSTRAINT owner_epochs_singleton_check CHECK (singleton = 1),
    epoch INTEGER NOT NULL
        CONSTRAINT owner_epochs_epoch_check CHECK (epoch >= 1),
    CONSTRAINT owner_epochs_pkey PRIMARY KEY (singleton)
) STRICT;

INSERT INTO hv_inference_owner_epochs (singleton, epoch) VALUES (1, 1);
