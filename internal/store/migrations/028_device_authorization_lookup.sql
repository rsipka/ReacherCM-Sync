CREATE INDEX device_authorizations_flow_lookup
    ON device_authorizations (redirect_uri, client_state, challenge);
