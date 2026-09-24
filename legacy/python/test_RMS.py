import numpy as np


def calculate_rms_for_periods(smpCnt_values, period_map):
    """
    Вычисляет RMS для списка значений тока с учетом разных периодов.

    Параметры:
    smpCnt_values (list of tuples): список кортежей (smpCnt, значение тока).
    period_map (dict): словарь, сопоставляющий максимальное smpCnt с количеством RMS значений.

    Возвращает:
    dict: словарь с ключами, соответствующими значениям smpCnt, и значениями, являющимися списками RMS значений.
    """
    # Предварительная обработка входных данных: группировка по секундам
    by_period = {}
    for smpCnt, value in smpCnt_values:
        period_key = max([k for k in period_map if smpCnt <= k], default=None)
        if period_key is not None:
            if period_key not in by_period:
                by_period[period_key] = []
            by_period[period_key].append(value)

    # Вычисление RMS для каждого периода
    rms_results = {}
    for period_key, values in by_period.items():
        segments = period_map[period_key]
        segment_length = len(values) // segments
        rms_values = []
        for i in range(segments):
            segment = values[i * segment_length: (i + 1) * segment_length]
            if len(segment) < segment_length:  # Если в сегменте меньше значений, чем ожидалось
                rms_values.append(0)  # RMS = 0 для сегментов с пропусками
            else:
                rms_value = np.sqrt(np.mean(np.square(segment)))
                rms_values.append(rms_value)
        rms_results[period_key] = rms_values

    return rms_results


# Пример использования функции
period_map = {
    999: 20,
    # 1199: 24,
    # 3999: 80,
    # 4799: 96,
    # 12799: 256,
    # 14399: 288,
}

# Предположим, у нас есть данные smpCnt_values с метками от 0 до 999 дважды (две секунды)
smpCnt_values_example = [(i % 2000, np.random.rand()) for i in range(1000)]

rms_results = calculate_rms_for_periods(smpCnt_values_example, period_map)
for period_key, rms_values in rms_results.items():
    print(f'RMS для {period_key}: {rms_values}')