// Package capture читает дампы pcap и pcapng потоково, без загрузки файла
// в память, и выдаёт кадры с номером (как в Wireshark) и меткой времени в нс.
// Контролирует linktype, FCS и метки времени, идущие назад.
package capture
