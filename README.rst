mirrorlist-server
=================

The mirrorlist-server uses the data created by `MirrorManager2
<https://github.com/fedora-infra/mirrormanager2>`_ to answer client request for
the "best" mirror.

This implementation of the mirrorlist-server is written in Rust. The original
version of the mirrorlist-server was part of the MirrorManager2 repository and
it is implemented using Python. While moving from Python2 to Python3 one of
the problems was that the data exchange format (Python Pickle) did not support
running the MirrorManager2 backend with Python2 and the mirrorlist frontend
with Python3. To have a Pickle independent data exchange format protobuf was
introduced. The first try to use protobuf in the python mirrorlist
implementation required a lot more memory than the Pickle based implementation
(3.5GB instead of 1.1GB). That is one of the reasons a new mirrorlist-server
implementation was needed.

Another reason to rewrite the mirrorlist-server is its architecture. The
Python based version requires the Apache HTTP server or something that can
run the included wsgi. The wsgi talks over a socket to the actual
mirrorlist-server. In Fedora's MirrorManager2 instance this runs in a container
which runs behind HAProxy. This implementation in Rust directly uses a HTTP
library to reduce the number of involved components.

In addition to being simpler this implementation also requires less memory
than the Python version.

generate-mirrorlist-cache
=========================

Another re-implementation of a part of MirrorManager2. generate-mirrorlist-cache
talks to the MirrorManager2 database to create the input files for the previously
mentioned mirrorlist-server. generate-mirrorlist-cache is a drop in replacement
for the Python script mm2_refresh_mirrorlist_cache.

In Fedora's setup the Python version requires up to 50 minutes and 10GB of memory.
This Rust version is finished in under one minute and only requires 600MB.

Directory aliases
-----------------

scan-primary-mirror records a symbolic link which points to a directory, for
example ``pub/epel/10z -> 10.3``, in the table ``directory_alias``.
generate-mirrorlist-cache adds every directory below ``pub/epel/10.3`` a second
time below ``pub/epel/10z``, with the same mirrors. A mirrorlist request for
``path=pub/epel/10z/Everything/x86_64`` is answered with URLs which contain
``10.3``, because not every mirror has the symbolic link. If the table does
not exist, no aliases are added.

Bundled Dependencies
--------------------

This project includes a vendored copy of the ``treebitmap`` library
(https://github.com/hroi/treebitmap) in ``src/treebitmap/``. The original
crate has been yanked from crates.io and the GitHub repository has been
archived, so the source code is included directly in this project.

The ``treebitmap`` library is licensed under the MIT license. See
``src/treebitmap/LICENSE-MIT`` for the full license text.

Building
--------

The project can be built using::

    $ cargo build

Testing
-------

The test suite needs ``bats`` and ``podman``. It starts a PostgreSQL
container, loads the test schema and runs ``cargo build``, ``cargo clippy``,
``cargo fmt --check`` and ``cargo test``::

    $ bats tests/test_cargo.bats

The PostgreSQL container publishes port 5432. If another PostgreSQL server
already listens on 5432, set ``DB_PORT`` to another port::

    $ DB_PORT=15432 bats tests/test_cargo.bats

Usage
-----

The mirrorlist-server requires multiple input files which all can be created
using MirrorManager2 or generate-mirrorlist-cache.

Excluding mirrors
-----------------

Entries starting with ``-`` in the ``country``, ``asn`` and ``netblock``
parameters exclude the matching mirrors from the response. Multiple entries
are separated by commas::

    /mirrorlist?repo=fedora-43&arch=x86_64&country=-XA
    /mirrorlist?repo=fedora-43&arch=x86_64&country=global,-XA,-XB
    /mirrorlist?repo=fedora-43&arch=x86_64&asn=-64500
    /mirrorlist?repo=fedora-43&arch=x86_64&netblock=-192.0.2.0/24

The exclusions are matched against the mirrors themselves:

- ``country`` matches the mirror's country (an ISO 3166 two-letter code; the
  examples here use the reserved codes XA/XB/XC).
- ``asn`` matches the AS number configured for the mirror host. Only the
  negative ``asn=-N`` form exists; positive ``asn=`` values are ignored.
- ``netblock`` matches the mirror's own resolved address(es), which
  ``generate-mirrorlist-cache`` stores per host from the mirror's host name. A
  single address is accepted; the mirror is excluded when one of its addresses
  lies inside the given netblock.

Exclusions apply before the fallbacks: a requested country whose mirrors are
all excluded falls back to the continent or the global list, and an exclusion
that removes every mirror leaves an empty list. ``country`` exclusions can be
combined with the existing inclusion forms, such as ``country=global,...``.

Up to 32 exclusion entries are honoured across the three parameters. Empty,
duplicate, malformed or unknown entries are ignored. Only exclusions that
matched at least one mirror are echoed in the ``#`` header of the response.

``netblock`` keeps its previous switch for the preferred-netblock lookup: the
lookup runs when the parameter is absent or exactly ``1``, and any other value
(``0``, ``2``, empty, arbitrary text) disables it. A value made only of
``-...`` exclusions does not disable the lookup, and ``netblock=1,-...`` keeps
it enabled.
