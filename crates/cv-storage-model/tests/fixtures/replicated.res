resource "volume-a" {
    net {
        protocol C;
        allow-two-primaries no;
    }
    disk {
        disk-barrier no;
        disk-flushes yes;
        disk-drain yes;
        md-flushes yes;
    }
    options {
        auto-promote no;
        quorum majority;
        on-no-quorum io-error;
        on-no-data-accessible io-error;
    }
    on "storage-a.example.internal" {
        node-id 0;
        address ipv4 192.0.2.10:7789;
        volume 0 {
            device /dev/drbd10;
            disk "/dev/example/0-volume-a";
            meta-disk internal;
        }
    }
    on "storage-b.example.internal" {
        node-id 1;
        address ipv4 192.0.2.11:7789;
        volume 0 {
            device /dev/drbd10;
            disk "/dev/example/1-volume-a";
            meta-disk "/dev/example/1-volume-a-meta";
        }
    }
    on "storage-c.example.internal" {
        node-id 2;
        address ipv4 192.0.2.12:7789;
        volume 0 {
            device /dev/drbd10;
            disk none;
        }
    }
    connection {
        host "storage-a.example.internal" port 7789;
        host "storage-b.example.internal" port 7789;
        net {
            cram-hmac-alg sha256;
            shared-secret "fixture-peer-0-1";
        }
    }
    connection {
        host "storage-a.example.internal" port 7789;
        host "storage-c.example.internal" port 7789;
        net {
            cram-hmac-alg sha256;
            shared-secret "fixture-peer-0-2";
        }
    }
    connection {
        host "storage-b.example.internal" port 7789;
        host "storage-c.example.internal" port 7789;
        net {
            cram-hmac-alg sha256;
            shared-secret "fixture-peer-1-2";
        }
    }
}
