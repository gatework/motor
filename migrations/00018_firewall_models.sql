-- +goose Up
ALTER TABLE firewall_objects DROP CONSTRAINT firewall_objects_kind_check,
    ADD CONSTRAINT firewall_objects_kind_check CHECK (kind IN
        ('zone','interface','route','address','address_group','service','service_group',
         'schedule','rule','rule_binding','static_nat','dynamic_nat','nat_pool','policy_route'));

-- +goose Down
ALTER TABLE firewall_objects DROP CONSTRAINT firewall_objects_kind_check,
    ADD CONSTRAINT firewall_objects_kind_check CHECK (kind IN
        ('zone','interface','route','address','address_group','service','service_group',
         'schedule','rule','rule_binding','static_nat','dynamic_nat','nat_pool'));
