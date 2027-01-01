-- Rows for the end-to-end exclusion test: four mirrors in the reserved
-- countries XA/XB/XC and documentation ASNs 64500-64503. Host names are
-- literal addresses, so generate-mirrorlist-cache does not need DNS.
-- Host 104 is IPv6 only and, like host 101, did not opt into ASN clients.

INSERT INTO site (id, user_active, admin_active, private) VALUES
	(9, true, true, false);

INSERT INTO host (id, name, site_id, user_active, admin_active, bandwidth_int,
	country, asn_clients, asn, max_connections, private, internet2, internet2_clients) VALUES
	(101, '192.0.2.10', 9, true, true, 100, 'XA', false, 64500, 10, false, false, false),
	(102, '198.51.100.20', 9, true, true, 100, 'XB', true, 64501, 10, false, false, false),
	(103, '203.0.113.30', 9, true, true, 100, 'XC', false, 64502, 10, false, false, false),
	(104, '2001:db8::40', 9, true, true, 100, 'XB', false, 64503, 10, false, false, false);

INSERT INTO directory (id, name, files, readable, ctime) VALUES
	(69, 'test/topdir', NULL, true, 0),
	(744, 'test/topdir/repodata', NULL, true, 0);

INSERT INTO category (id, topdir_id) VALUES (4, 69);
INSERT INTO category_directory (category_id, directory_id) VALUES (4, 744);

INSERT INTO file_detail (id, directory_id, filename, "timestamp", size, sha1, md5, sha256, sha512) VALUES
	(72, 744, 'repomd.xml', 992465, 177, 'sha1sum', 'md5sum', 'sha256sum', 'sha512sum');

INSERT INTO host_category (id, host_id, category_id, always_up2date) VALUES
	(1, 101, 4, true),
	(2, 102, 4, true),
	(3, 103, 4, true),
	(4, 104, 4, true);

INSERT INTO host_category_url (id, host_category_id, url, private) VALUES
	(11, 1, 'http://mirror-xa.example/pub', false),
	(12, 2, 'http://mirror-xb.example/pub', false),
	(13, 3, 'http://mirror-xc.example/pub', false),
	(14, 4, 'http://mirror-xb6.example/pub', false);

INSERT INTO repository (id, prefix, category_id, version_id, arch_id, directory_id, disabled) VALUES
	(1, 'fedora', 4, 6, 8, 744, false);
INSERT INTO arch (id, name) VALUES (8, 'x86_64');
INSERT INTO repository_redirect (id, from_repo, to_repo) VALUES
	(1, 'alias-repo', 'fedora');

INSERT INTO country_continent_redirect (id, country, continent) VALUES
	(1, 'XA', 'EU'),
	(2, 'XB', 'EU'),
	(3, 'XC', 'AS');

INSERT INTO netblock_country (id, netblock, country) VALUES
	(1, '203.0.113.0/24', 'XA');
