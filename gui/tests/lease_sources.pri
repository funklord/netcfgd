# The leases tab and what it writes with: the interface, access point and
# firewall dialogs, and what those are made of.
LEASE_NAMES = leases_view lease_dialog table_view ncfg_connection interface_dialog dns_security \
	word_checks choice_edit hook_dialog probe_dialog address_editors layout in_window \
	access_point_dialog firewall_dialog traffic_dialog
for(name, LEASE_NAMES) {
	SOURCES += $$PWD/../src/$${name}.cpp
	exists($$PWD/../src/$${name}.h): HEADERS += $$PWD/../src/$${name}.h
}
HEADERS += $$PWD/../src/pane_read.h
