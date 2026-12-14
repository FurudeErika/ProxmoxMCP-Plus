"""A shared storage is listed once, not once per cluster node."""
from proxmox_mcp.tools.backup import BackupTools
from proxmox_mcp.tools.iso import ISOTools


class _Content:
    def __init__(self, api, node, storage):
        self._api, self._node, self._storage = api, node, storage

    def get(self, **params):
        self._api.content_calls.append((self._node, self._storage))
        if (self._node, self._storage) in self._api.failing:
            raise ConnectionError(f"{self._node} timed out")
        wanted = params.get("content")
        return [
            v for v in self._api.volumes[(self._node, self._storage)]
            if not wanted or v["volid"].split(":", 1)[1].startswith(wanted + "/")
        ]


class _Storage:
    def __init__(self, api, node):
        self._api, self._node = api, node

    def get(self):
        return list(self._api.storages[self._node])

    def __call__(self, name):
        return type("S", (), {"content": _Content(self._api, self._node, name)})()


class _Node:
    def __init__(self, api, node):
        self.storage = _Storage(api, node)


class FakeCluster:
    """Online nodes (two by default). ``nfs`` is shared and listed by every node; ``local`` is per node.

    ``failing`` holds ``(node, storage)`` pairs whose content read raises.
    """

    def __init__(self, shared_flag=1, failing=(), node_count=2):
        self.content_calls = []
        self.failing = set(failing)
        self.node_names = [f"pve{i}" for i in range(1, node_count + 1)]
        entry = lambda name, content, shared: {  # noqa: E731
            "storage": name, "content": content, "shared": shared, "active": 1,
        }
        self.storages = {
            name: [entry("nfs", "backup,iso,vztmpl", shared_flag), entry("local", "backup,iso", 0)]
            for name in self.node_names
        }
        nfs = [
            {"volid": "nfs:backup/vzdump-qemu-100.vma.zst", "vmid": 100, "ctime": 3, "size": 10},
            {"volid": "nfs:iso/debian.iso", "size": 10},
            {"volid": "nfs:vztmpl/alpine.tar.zst", "size": 10},
        ]
        self.volumes = {(name, "nfs"): nfs for name in self.node_names}
        self.volumes.update({(name, "local"): [] for name in self.node_names})
        self.volumes.update({
            ("pve1", "local"): [
                {"volid": "local:backup/vzdump-lxc-101.tar.zst", "vmid": 101, "ctime": 2, "size": 5},
                {"volid": "local:iso/pve1-only.iso", "size": 5},
            ],
            ("pve2", "local"): [
                {"volid": "local:backup/vzdump-lxc-102.tar.zst", "vmid": 102, "ctime": 1, "size": 5},
                {"volid": "local:iso/pve2-only.iso", "size": 5},
            ],
        })

    @property
    def nodes(self):
        cluster = self

        class _Nodes:
            def get(self):
                return [{"node": name, "status": "online"} for name in cluster.node_names]

            def __call__(self, name):
                return _Node(cluster, name)

        return _Nodes()


def test_list_backups_reports_a_shared_storage_once():
    api = FakeCluster()

    text = BackupTools(api).list_backups()[0].text

    assert text.count("nfs:backup/vzdump-qemu-100.vma.zst") == 1
    # Per-node storage is still listed for every node.
    assert "local:backup/vzdump-lxc-101.tar.zst" in text
    assert "local:backup/vzdump-lxc-102.tar.zst" in text
    # The shared storage is read from the first node only.
    assert [c for c in api.content_calls if c[1] == "nfs"] == [("pve1", "nfs")]


def test_list_isos_and_templates_report_a_shared_storage_once():
    api = FakeCluster()

    isos = ISOTools(api).list_isos()[0].text
    templates = ISOTools(api).list_templates()[0].text

    assert isos.count("nfs:iso/debian.iso") == 1
    assert "local:iso/pve1-only.iso" in isos and "local:iso/pve2-only.iso" in isos
    assert templates.count("nfs:vztmpl/alpine.tar.zst") == 1


def test_a_storage_that_is_not_shared_is_listed_per_node():
    api = FakeCluster(shared_flag=0)

    text = BackupTools(api).list_backups()[0].text

    assert text.count("nfs:backup/vzdump-qemu-100.vma.zst") == 2


def test_shared_storage_is_read_from_the_next_node_when_the_first_fails():
    api = FakeCluster(failing={("pve1", "nfs")})

    text = BackupTools(api).list_backups()[0].text

    assert text.count("nfs:backup/vzdump-qemu-100.vma.zst") == 1
    # The second node filled the gap, so the listing is not reported as partial.
    assert "partial" not in text.lower()


def test_iso_listing_is_complete_when_a_later_node_reads_the_shared_storage():
    api = FakeCluster(failing={("pve1", "nfs")})

    output = ISOTools(api).list_isos()

    assert output[0].text.count("nfs:iso/debian.iso") == 1
    assert len(output) == 1  # no incomplete-inventory notice


THREE_NODES_TWO_FAIL = {"failing": {("pve1", "nfs"), ("pve2", "nfs")}, "node_count": 3}


def test_backups_clear_every_earlier_shared_failure_on_a_three_node_cluster():
    api = FakeCluster(**THREE_NODES_TWO_FAIL)

    output = BackupTools(api).list_backups()
    text = output[0].text

    assert text.count("nfs:backup/vzdump-qemu-100.vma.zst") == 1
    assert "partial" not in text.lower()
    assert "INCOMPLETE_INVENTORY" not in "".join(c.text for c in output)
    assert [c for c in api.content_calls if c[1] == "nfs"] == [
        ("pve1", "nfs"), ("pve2", "nfs"), ("pve3", "nfs"),
    ]


def test_isos_and_templates_clear_every_earlier_shared_failure_on_a_three_node_cluster():
    isos = ISOTools(FakeCluster(**THREE_NODES_TWO_FAIL)).list_isos()
    templates = ISOTools(FakeCluster(**THREE_NODES_TWO_FAIL)).list_templates()

    assert isos[0].text.count("nfs:iso/debian.iso") == 1
    assert len(isos) == 1  # no incomplete-inventory notice
    assert templates[0].text.count("nfs:vztmpl/alpine.tar.zst") == 1
    assert len(templates) == 1


def test_is_shared_storage_reads_the_proxmox_flag():
    from proxmox_mcp.tools.base import is_shared_storage

    assert is_shared_storage({"storage": "nfs", "shared": 1})
    assert is_shared_storage({"storage": "nfs", "shared": "1"})
    assert is_shared_storage({"storage": "nfs", "shared": True})
    assert not is_shared_storage({"storage": "local", "shared": 0})
    assert not is_shared_storage({"storage": "local"})
    assert not is_shared_storage("local")
