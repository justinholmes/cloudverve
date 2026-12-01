resource "volume-a" {
    net {
        protocol C;
    }
    options {
        quorum majority;
        on-no-quorum io-error;
        on-no-data-accessible io-error;
    }
    on "storage-a.example.internal" {
        node-id 0;
        address ipv4 192.0.2.10:7789;
        volume 0 {
            device /dev/drbd10;
            disk "/dev/example/volume-a";
            meta-disk internal;
        }
    }
    on "storage-b.example.internal" {
        node-id 1;
        address ipv4 192.0.2.11:7789;
        volume 0 {
            device /dev/drbd10;
            disk "/dev/example/volume-a";
            meta-disk internal;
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
    connection-mesh {
        hosts "storage-a.example.internal" "storage-b.example.internal" "storage-c.example.internal";
    }
}
