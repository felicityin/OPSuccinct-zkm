-- A failed request of one Batch whose failure is the Batch's own: what it
-- published does not pass the check its proof makes. Such a Batch is passed
-- over for another registered at the same height on the same parent. Other
-- failures (a proof that failed while proving, an input a node did not
-- serve) say nothing about the Batch and leave this false.
ALTER TABLE requests ADD COLUMN batch_rejected BOOLEAN NOT NULL DEFAULT FALSE;
