-- A node's renewal request is good once: the nonces of the renewals the
-- panel accepted for a node since it enrolled (one per line). A request
-- that carries one of them again is refused, so a recorded renewal cannot
-- be sent a second time to rotate the node's certificates.
ALTER TABLE gateway_nodes ADD COLUMN renew_nonces TEXT NOT NULL DEFAULT '';
