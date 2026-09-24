import struct
import time
from collections import defaultdict
from datetime import datetime

import dpkt
import psutil

"""Функция расчёта использованной ОЗУ"""
def memory_usage():
    process = psutil.Process()
    memory_info = process.memory_info()

    print(f"Использование ОЗУ программой: {memory_info.rss / (1024 * 1024):.2f} MB")


"""Преобразование секунд с начала эпохи в объект datetime"""
def format_timestamp(timestamp):

    dt = datetime.utcfromtimestamp(timestamp)
    return dt.strftime('%H:%M:%S, ') + f"{int((timestamp - int(timestamp)) * 1_000_000):06d}"


"""Преобразует MAC-адрес из байтов в строковый формат"""
def mac_addr(address):
    return ':'.join('%02x' % b for b in address)


"""Функция чтениея PCAP, определения пакетов с ethType x8100 x88ba, получения данных из !parse_sv_packet и 
!parse_prp_packet"""
def analyze_pcap(file_path):
    sv_data = defaultdict(list)  # Словарь для хранения данных по каждому svID
    with open(file_path, 'rb') as f:
        pcap = dpkt.pcap.Reader(f)
        packet_number = 0
        for timestamp, buf in pcap:
            packet_number += 1
            eth = dpkt.ethernet.Ethernet(buf)
            vlan_id = None
            # Инициализация vlan_id значением по умолчанию
            if eth.type == 0x8100 or eth.type == 0x88ba:
                # Проверка на наличие VLAN Tag
                if eth.type == dpkt.ethernet.ETH_TYPE_8021Q:
                    # Распаковка VLAN тега
                    vlan_tagged_frame = dpkt.ethernet.Ethernet(buf)
                    vlan_id = vlan_tagged_frame.vlan_tags[0].id

                noASDU_result = find_noASDU(buf)
                if noASDU_result is False:
                    continue
                # Обработка только пакетов с Eth.Type 0x8100 0x88ba
                sequence_number, prp_lan, status_prp = parse_prp_packet(buf)
                noASDU, sv_ids, smpCnts, smpSynchs, dataset_values = parse_sv_packet(buf)
                # Обработка случая с множественными блоками ASDU
                for i in range(noASDU):
                    sv_id = sv_ids[i] if i < len(sv_ids) else None
                    smpCnt = smpCnts[i] if i < len(smpCnts) else None
                    smpSynch = smpSynchs[i] if i < len(smpSynchs) else None
                    dataset_values = dataset_values[i] if i < len(dataset_values) else None
                    # Сохранение данных по каждому блоку ASDU
                    if sv_id is not None:
                        sv_data[sv_id].append((packet_number, smpCnt, smpSynch, timestamp, eth.src, eth.dst, vlan_id, sequence_number, prp_lan, status_prp, noASDU))
    return sv_data


""" Функция проверки фрейма IEC 62439 Part 3 на вход данные из !analyze_pcap"""
def parse_prp_packet(packet):
    # Проверяем наличие суффикса PRP в конце пакета
    sequence_number, prp_lan, status_prp = None, None, None

    if packet.endswith(b'\x88\xfb'):
        status_prp = 'PRP 62439 Part 3: Тег есть в пакете'

        # Извлекаем Sequence Number и prp.trailer.prp_lan
        sequence_number = int.from_bytes(packet[-6:-4], 'big')

        # prp.trailer.prp_lan может быть определён двумя байтами перед Sequence Number
        prp_lan_raw = (packet[-4:-3])
        prp_lan_hex = prp_lan_raw.hex().upper()
        # print (prp_lan_hex)
        if prp_lan_hex == 'A0':
            prp_lan = 'LAN A'
        elif prp_lan_hex == 'B0':
            prp_lan = 'LAN B'
        else:
            prp_lan = 'Неизвестно'

    else:
        status_prp = 'PRP 62439 Part 3: Нет в пакете'
    return sequence_number, prp_lan, status_prp


"""Функция для сбора данных по svID на вход данные из !analyze_pcap"""
def parse_sv_packet(packet):
    noASDU, svID_indexes = find_noASDU(packet)
    if not svID_indexes or noASDU is None:
        return None, [], [], [], []

    sv_ids, smpCnts, smpSynchs, dataset_values = [], [], [], []

    # Итерация по индексам начала каждого блока svID
    for start_of_noASDU in svID_indexes:
        start = start_of_noASDU  # Начальный индекс для текущего блока ASDU
        sv_id, smpCnt, smpSynch = None, None, None
        tags = {
            'svID': b'\x80',
            'smpCnt': b'\x82',
            'smpSynch': b'\x85',
            'dataset': b'\x87',
        }
        for field_name, tag in tags.items():
            if tag != b'\x87':  # Для тегов, отличных от b'\x87', ожидаем 2 возвращаемых значения
                value, num_channels, new_start = extract_61850_sv(packet, tag, start)
                num_channels = None  # num_channels не применимо для других тегов
            else:  # Для тега b'\x87', ожидаем 3 возвращаемых значения
                value, num_channels, new_start = extract_61850_sv(packet, tag, start)
                dataset_values.append(value)  # Сохраняем значения из DataSet
            if value is not None:
                if field_name == 'svID':
                    sv_id = value.decode('ascii')
                    sv_ids.append(sv_id)
                elif field_name == 'smpCnt':
                    smpCnt = value
                    smpCnts.append(smpCnt)
                elif field_name == 'smpSynch':
                    smpSynch = value
                    smpSynchs.append(smpSynch)
            # Обновляем start для следующего поля внутри текущего блока ASDU
            start = new_start


    return noASDU, sv_ids, smpCnts, smpSynchs, dataset_values


""" Функция для поиска начала noASDU в пакете 61850 9-2 """
def find_noASDU(packet):
    common_parts = [b'\x80\x01\x01\xa2', b'\x80\x01\x02\xa2', b'\x80\x01\x06\xa2', b'\x80\x01\x08\xa2']
    svID_indexes = []  # Используем список для хранения индексов
    first_value = None  # Для хранения значения после первого вхождения тега x80
    noASDU = None

    for common_part in common_parts:
        common_index = packet.find(common_part)
        if common_index != -1:
            noASDU = int(common_part[2])  # Извлекаем количество ASDU из common_part
            start_search_index = common_index + len(common_part)

            # Для каждого ASDU находим индекс начала svID
            for _ in range(noASDU):
                svID_index = packet.find(b'\x80', start_search_index)
                while svID_index != -1:
                    # Извлекаем значение после тега и проверяем его
                    current_value = extract_value_after_tag(packet, svID_index)
                    if first_value is None:
                        first_value = current_value  # Сохраняем первое найденное значение
                        svID_indexes.append(svID_index)
                        start_search_index = svID_index + 1
                        break  # Продолжаем поиск следующего svID
                    elif current_value == first_value:
                        svID_indexes.append(svID_index)
                        start_search_index = svID_index + 1
                        break  # Продолжаем поиск следующего svID
                    else:
                        # Если значение отличается, продолжаем поиск следующего вхождения тега x80
                        start_search_index = svID_index + 1
                        svID_index = packet.find(b'\x80', start_search_index)
            break  # Выходим из цикла после обработки найденного common_part

    if noASDU is None:
        return False  # Возвращаем специальное значение, если условие не выполнено
    else:
        return noASDU, svID_indexes


"""Подфункция чтения SVID и сравнения для тега x80"""
def extract_value_after_tag(packet, tag_index):
    # Длина поля находится сразу после тега
    length = packet[tag_index + 1]
    # Значение находится после длины и имеет размер length
    value = packet[tag_index + 2:tag_index + 2 + length]
    return value


""" Подфункция для извлечения значения по тегу для протокола 61850 9-2 """
def extract_61850_sv(packet, tag, start):
    tag_index = packet.find(tag, start)
    if tag_index == -1:
        return None, start

    num_channels = None

    # Длина поля находится сразу после тега
    length = packet[tag_index + 1]
    value = packet[tag_index + 2:tag_index + 2 + length]

    # поле svID, декодируем его как ASCII строку
    if tag == b'\x80':
        value = value
        # value = value.decode('ascii')

    # поле dataset
    elif tag == b'\x81':
        value = value

    # поле smpCnt фиксированная длина 2
    elif tag == b'\x82' and length == 2:  # Дополнительная проверка для smpCnt
        value = struct.unpack('!H', value)[0]
    elif tag == b'\x82' and length != 2:  # Обработка случая, когда длина не равна 2
        # print("Ошибка: Длина данных для smpCnt не равна 2 байтам.")
        value = None

    # поле confRev фиксированная длина 4
    elif tag == b'\x83' and length == 4:  # Убедитесь, что длина данных для confRev равна 4 байтам
        value = struct.unpack('!I', value)[0]
    elif tag == b'\x83' and length != 4:  # Если длина данных не соответствует 4 байтам
        # print("Ошибка: Длина данных для confRev не равна 4 байтам.")
        value = None

        # поле smpSynch фиксированная длина 1
    elif tag == b'\x85'and length == 1:
        synch_map = {b'\x00': "NoSync", b'\x01': "Local", b'\x02': "Global"}
        value = synch_map.get(value, "Unknown")  # По умолчанию "Unknown", если значение не найдено
    elif tag == b'\x85' and length != 1:  # Если длина данных не соответствует 1 байтам
        # print("Ошибка: Длина данных для smpSynch не равна 1 байту.")
        value = None

        # поле smpRate фиксированная длина 2
    elif tag == b'\x86' and length == 2:
        value = struct.unpack('!H', value)[0]
    elif tag == b'\x86' and length != 2:  # Если длина данных не соответствует 2 байтам
        # print("Ошибка: Длина данных для smpRate не равна 2 байт.")
        value = None
        # поле DataSet val_mag + quality
    elif tag == b'\x87':
        # Вызываем функцию parse_tag_87 для обработки тега b'\x87'
        num_channels, channels = parse_tag_87(value, length)
        value = channels  # Список каналов становится значением для возврата

    new_start = tag_index + 2 + length
    return value, num_channels, new_start

""" Подфункция для извлечения значения по тегу 87 детализация качества для протокола 61850 9-2 """
def parse_quality(quality_bytes):
    # Разбор байтов на основе структуры данных Quality
    validity = (quality_bytes[0] & 0xC0) >> 6  # Старший и предстарший биты первого байта
    overflow = (quality_bytes[0] & 0x01) != 0  # Первый бит
    out_of_range = (quality_bytes[0] & 0x02) != 0  # Второй бит
    bad_reference = (quality_bytes[0] & 0x04) != 0  # Третий бит
    oscillatory = (quality_bytes[0] & 0x08) != 0  # Четвертый бит
    failure = (quality_bytes[0] & 0x10) != 0  # Пятый бит
    old_data = (quality_bytes[0] & 0x20) != 0  # Шестой бит
    inconsistent = (quality_bytes[0] & 0x40) != 0  # Седьмой бит
    inaccurate = (quality_bytes[0] & 0x80) != 0  # Восьмой бит
    source = (quality_bytes[1] & 0x80) != 0
    test = (quality_bytes[1] & 0x40) != 0  # Седьмой бит второго байта
    operator_blocked = (quality_bytes[1] & 0x20) != 0  # Шестой бит второго байта

    if source == True:  # Восьмой бит второго байта
        source = "process"
    else:
        source = "substituted"
    # Создание словаря с информацией о качестве
    quality = {
        'validity': validity,
        '"Переполнение" overflow': overflow,
        '"Выход за пределы" out_of_range': out_of_range,
        '"Ошибка калибровки" bad_reference': bad_reference,
        '"Дребезг контактов" oscillatory': oscillatory,
        '"Ошибка устройства" failure': failure,
        '"Устаревание информации" old_data': old_data,
        '"Противоречивость" inconsistent': inconsistent,
        '"Несоответствие заявленной точности" inaccurate': inaccurate,
        '"Источник" source': source,
        '"Тест" test': test,
        '"Блокировка" operator_blocked': operator_blocked
    }
    return quality

""" Подфункция для извлечения значения по тегу 87 Значение+качество для протокола 61850 9-2 """
def parse_tag_87(value, length):
    num_channels = length // 8  # Вычисляем количество каналов
    channels = []
    for i in range(num_channels):
        start_idx = i * 8
        # val_mag_bytes = value[start_idx:start_idx + 4]
        quality_bytes = value[start_idx + 4:start_idx + 8]

        # Преобразуем Val.mag во float, так как это FLOAT32
        # val_mag = struct.unpack('!f', val_mag_bytes)[0]

        # Разбор Quality
        quality = parse_quality(quality_bytes)

        channels.append({'quality': quality})

    return num_channels, channels

"""Функция парсинга и вывода информации по SV пакетам из pcap"""
def analyze_sv_data(sv_data):
    # Инициализация table_data за пределами цикла
    table_info = []
    table_error = []
    table_warning = []
    # Периоды SV точек на период * 50 -1
    max_smpCnt_values = [999, 1199, 3999, 4799, 12799, 14399]

    # Сообщения о периоде в зависимости от максимального smpCnt
    period_messages = {
        999: '20 (1000 Гц)',
        1199: '24 (1200 Гц)',
        3999: '80 (4000 Гц)',
        4799: '96 (4800 Гц)',
        12799: '256 (12800 Гц)',
        14399: '288 (14400 Гц)',
    }
    for sv_id, data in sv_data.items():
        # Расчет timestamps пакета с последним smpCnt = 0 и общее количество пакетов
        last_smpCnt_zero_timestamp = None
        total_packets = len(data)  # Общее количество пакетов для svid
        for packet in data:
            if packet[1] == 0:  # smpCnt = 0
                last_smpCnt_zero_timestamp = packet[3]  # Timestamp этого пакета
                timestamp_smpCnt0 = format_timestamp(last_smpCnt_zero_timestamp)

        smpCnt_values = [d[1] for d in data]  #Добавлено извлечение smpCnt
        smpSynch_values = [d[2] for d in data]  #Добавлено извлечение smpSynch
        timestamps = [d[3] for d in data]  # Добавлено извлечение меток времени
        mac_src_list = [d[4] for d in data]  # Добавлено извлечение mac_src
        mac_dst_list = [d[5] for d in data]  # Добавлено извлечение mac_src
        vlan_id_values = [d[6] for d in data]  # Добавлено извлечение vlanid
        sequence_number_list = [d[7] for d in data]  # Добавлено извлечение sequence_number prp
        prp_lan_values = [d[8] for d in data]  # Добавлено извлечение prp_lan prp
        prp_status_values = [d[9] for d in data]  # Добавлено извлечение prp_status
        noASDU_values = [d[10] for d in data]  # Добавлено извлечение noASDU

        smpSynch_changes = len(set(smpSynch_values)) > 1
        min_smpCnt, max_smpCnt = min(smpCnt_values), max(smpCnt_values) if smpCnt_values else (None, None)
        smpCnt_compliance = max_smpCnt in max_smpCnt_values
        period_message = period_messages.get(max_smpCnt, "Нестандартизированный период") if max_smpCnt else "Неопределено"
        correct_smpCnt = 'Неизвестно'
        correct_order = True

        # Извлечение и преобразование первого MAC-адреса в список (если список не пустой)
        mac_src = mac_addr(mac_src_list[0]) if mac_src_list else "Unknown"
        mac_dst = mac_addr(mac_dst_list[0]) if mac_src_list else "Unknown"

        # manufacturer_src = get_manufacturer(mac_src, oui_database)

        vlan_id = vlan_id_values[0] if vlan_id_values else "Неизвестно"
        prp_status = prp_status_values[0] if prp_status_values else "Неизвестно"
        prp_lan = prp_lan_values[0] if prp_lan_values else "Неизвестно"
        noASDU = noASDU_values[0] if noASDU_values else "Неизвестно"
        # Инициализируем переменные для хранения первого и последнего значений smpSynch
        first_smpSynch = smpSynch_values[0] if smpSynch_values else "Неизвестно"
        last_smpSynch = smpSynch_values[-1] if smpSynch_values else "Неизвестно"
        prev_smpSynch = None

        for i in range(1, len(smpCnt_values)):
            expected = None
            (packet_number_prev, smpCnt_prev, smpSynch_prev, timestamp_prev, mac_src_prev, mac_dst_prev,
             vlan_id_prev, sequence_number_prev, prp_lan_prev, prp_status_prev, noASDU_prev ) = data[i - 1]
            (packet_number_current, smpCnt_current, smpSynch_current, timestamp_current, mac_src_current,
             mac_dst_current, vlan_id_current, sequence_number_current, prp_lan_current, prp_status_current, noASDU_current) = data[i]

            # Расчет дельты времени на основе максимального значения smpCnt
            delta_time = 1.0 / (max_smpCnt + 1)  # в секундах
            if koeff_sv_delta is None:
                koeff_sv_delta = 5
                if noASDU == 2:
                    delta_time *= 2
                    koeff_sv_delta = 3
                elif noASDU == 6:
                    delta_time *= 6
                    koeff_sv_delta = 3
                elif noASDU == 8:
                    delta_time *= 8
                    koeff_sv_delta = 2

            # Разница времени между пакетами
            time_diff = timestamps[i] - timestamps[i - 1]
            time_resync_min = 0.99
            time_resync_max = 1.01

            # Проверка изменения prp lan
            if prp_lan_prev is not None and prp_lan_current != prp_lan_prev:
                table_error.append(
                    [sv_id, "#PRR Error", format_timestamp(timestamp_prev), packet_number_prev,
                     format_timestamp(timestamp_current), packet_number_current,
                     f"изменение PRP LAN c {prp_lan_prev} на {prp_lan_current}"])
            prp_lan_prev = prp_lan_current

            # Проверка изменения smpSynch
            if smpSynch_prev is not None and smpSynch_current != smpSynch_prev:
                table_error.append(
                    [sv_id, "#smpSynch", format_timestamp(timestamp_prev), packet_number_prev,
                     format_timestamp(timestamp_current), packet_number_current,
                     f"изменение флага синхронизации SV потока с {smpSynch_prev} на {smpSynch_current}"])
            smpSynch_prev = smpSynch_current  # Обновление предыдущего значения smpSynch для следующего сравнения

            # Расчет ожидаемого значения smpCnt
            expected = (smpCnt_prev + 1) % (max_smpCnt + 1)

            # Проверка smpCnt на дублирование или сдвиг
            if smpCnt_current != expected:
                correct_order = False
                shift_value = smpCnt_current - expected
                direction = "вперёд" if shift_value > 0 else "назад"
                table_error.append(
                    [sv_id, "#smpCnt shift", format_timestamp(timestamp_prev), packet_number_prev,
                     format_timestamp(timestamp_current), packet_number_current,
                     f"значение smpCnt сместилось на {abs(shift_value)} {direction}, ожидаемое значение smpCnt: {expected}, полученное значение smpCnt: {smpCnt_current} "])
                if time_diff <= delta_time and prp_lan_prev != prp_lan_current and smpCnt_prev == smpCnt_current:
                    correct_order = False
                    table_error.append(
                        [sv_id, "#PRR Error", format_timestamp(timestamp_prev), packet_number_prev,
                         format_timestamp(timestamp_current), packet_number_current,
                         f"дублирование пакетов SV, полученное значение smpCnt: {smpCnt_current}, RPR LAN изменился с {prp_lan_prev} на {prp_lan_current}"])
                elif time_diff <= delta_time and smpCnt_prev == smpCnt_current:
                    correct_order = False
                    table_error.append(
                        [sv_id, "#smpCnt shift", format_timestamp(timestamp_prev), packet_number_prev,
                         format_timestamp(timestamp_current), packet_number_current,
                         f"дублирование пакетов SV, полученное значение smpCnt: {smpCnt_current}, ожидаемое значение smpCnt:{smpCnt_current+1}"])
                elif time_diff > (delta_time * koeff_sv_delta):
                    # Поток потерян
                    table_error.append(
                        [sv_id, "#SV Lost", format_timestamp(timestamp_prev), packet_number_prev,
                         format_timestamp(timestamp_current), packet_number_current,
                         f"SV поток отсутствовал {time_diff:.6f}, эталонное время между пакетами: {delta_time:.6f}, допустимое: {(delta_time * koeff_sv_delta):.6f}"])

            # Условия для time_diff
            if time_diff > (delta_time * koeff_sv_delta):
                table_warning.append(
                    [sv_id, "#Time shift", format_timestamp(timestamp_prev), packet_number_prev,
                     format_timestamp(timestamp_current), packet_number_current,
                     f"между пакетами с smpCnt: {smpCnt_prev} и с smpCnt: {smpCnt_current}, сдвиг времени на: {time_diff:.6f}, эталонное время между пакетами: {delta_time:.6f}, допустимое: {(delta_time * koeff_sv_delta):.6f}"])

        if correct_order == True:
            correct_smpCnt = "Корректен"
        else:
            correct_smpCnt = "Нарушен"

        if timestamp_smpCnt0 is None:
            timestamp_smpCnt0 = "Не определён"

        table_info.append(
        [sv_id, noASDU, total_packets, timestamp_smpCnt0, mac_src, mac_dst, period_message, last_smpSynch, min_smpCnt, max_smpCnt,
         correct_smpCnt, vlan_id, prp_lan])
    return table_info, table_error, table_warning

"""Функция запуска кода"""
def start_pcap_analysis(file_path):
    if file_path is None:
        print("Ошибка: Не указан путь к файлу.")
        return
    with open(file_path, 'rb') as f:
        start_time = time.time()
        memory_usage_before = psutil.Process().memory_info().rss / (1024 * 1024)
        sv_data = analyze_pcap(file_path)
        table_info, table_error, table_warning = analyze_sv_data(sv_data)
        # Измерение использования памяти после выполнения программы
        memory_usage_after = psutil.Process().memory_info().rss / (1024 * 1024)

        # Вычисление потребления памяти
        memory_usage_delta = memory_usage_after - memory_usage_before

        # Вычисление времени выполнения
        end_time = time.time()
        execution_time = end_time - start_time

    return table_info, table_error, table_warning, memory_usage_delta, execution_time


#  Включать для отладки
if __name__ == "__main__":
    # Путь к pcap файлу
    file_path = r"W:\IPK_Патч_Core_Linux\PYTHON\pcap_test\eth0_dump_23_54_13_29-10-2022.pcap"
    # file_path = r"W:\IPK_Патч_Core_Linux\PYTHON\pcap_test\2 ASDU\test1_2svid.pcap"

    noASDU, sv_ids, smpCnts, smpSynchs, dataset_values = analyze_pcap(file_path)
    print(noASDU, sv_ids, smpCnts, smpSynchs, dataset_values)