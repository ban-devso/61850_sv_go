// Признаки quality точки ряда state [06, «Ряды»]: биты маски. Отдельный
// модуль без импортов: его подключает и mock-сервер (конфиг Vite).

export const Q_INVALID = 1;
export const Q_RESERVED = 2;
export const Q_QUESTIONABLE = 4;
export const Q_TEST = 8;
/** substituted или operatorBlocked. */
export const Q_SUBSTITUTED = 16;
/** failure или oldData. */
export const Q_FAILURE = 32;
/** overflow, outOfRange, badReference, oscillatory, inconsistent, inaccurate. */
export const Q_DETAIL = 64;
export const Q_DERIVED = 128;
