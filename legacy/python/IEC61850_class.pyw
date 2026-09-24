import fileinput
from os import path
import os
import pandas as pd
import pcap_sv_module
from PySide6.QtCore import (Qt, QThread, Signal, Slot)
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import (QApplication)
from PySide6.QtWidgets import (QDialog, QMessageBox, QFileDialog, QTableWidgetItem)
from openpyxl import Workbook
from openpyxl.styles import Border, Side, Font
from openpyxl.utils.dataframe import dataframe_to_rows

from ui_61850_9_2_pcap import Ui_pcap_61850


def log(log_file, data):
    with open(log_file, 'a', encoding='utf-8') as f:
        f.write(data + '\n')

# Окно мониторинга GSM И DAS процессов
class ExtendedDialog61850(QDialog, Ui_pcap_61850):

    # //////////////////////////////////////////////////////////////////////////////
    # Перемещение окна
    def mousePressEvent(self, event: QMouseEvent):
        if event.button() == Qt.LeftButton:
            self.oldPos = event.globalPosition().toPoint()

    def mouseMoveEvent(self, event: QMouseEvent):
        if event.buttons() & Qt.LeftButton and self.oldPos is not None:
            newPos = event.globalPosition().toPoint()
            delta = newPos - self.oldPos
            self.move(self.pos() + delta)
            self.oldPos = newPos

    # //////////////////////////////////////////////////////////////////////////////
    # Закрытие окна
    def close_window(self):
        # self.data_retrieval_thread_gsm.stop_gsm()
        # self.data_retrieval_thread_proc.stop_proc()
        self.close()

    def __init__(self, main_window, parent=None):
    # def __init__(self, main_window=None, parent=None):
        super().__init__(parent)
        self.setupUi(self)
        self.main_window = main_window
        self.setWindowFlags(Qt.FramelessWindowHint | Qt.Window)
        self.setAttribute(Qt.WA_TranslucentBackground)
        self.setStyleSheet("background-color: rgba(255, 255, 255, 0); border-radius: 10px;")
        self.oldPos = None
        # //////////////////////////////////////////////////////////////////////////////
        self.exit_App.clicked.connect(self.close_window)
        # //////////////////////////////////////////////////////////////////////////////
        # Объявление переменных
        self.file_path = None
        self.folder = None
        self.name_file = None
        # //////////////////////////////////////////////////////////////////////////////
        # Кнопки панели управления
        self.button_pcap_file.clicked.connect(self.on_button_pcap_file_click)
        self.button_analysis_start.clicked.connect(self.on_button_analysis_start)
        # self.button_analysis_stop.clicked.connect(self.on_button_pcap_stop_click)
        self.button_exel.clicked.connect(self.on_button_exel)
        self.button_clear.clicked.connect(self.on_button_clear_click)
        # //////////////////////////////////////////////////////////////////////////////
        self.pcap_thread = PCAPThread(self)
        self.pcap_thread.finished.connect(self.on_pcap_thread_finished)
        # self.pcap_thread.progress_updated.connect(self.update_pcap_progress_bar)
        self.pcap_thread.info_updated.connect(self.update_table_pcap)
        self.pcap_thread.table_updated.connect(self.update_table_error_and_warning)
        self.pcap_thread.error_occurred.connect(self.handle_error)
        self.pcap_thread.memory_updated.connect(self.memory_use_update)
        self.pcap_thread.time_updated.connect(self.time_use_update)


    # Функция для выполнения операций по нажатию кнопки выбрать файл pcap
    def on_button_pcap_file_click(self):
        options = QFileDialog.Options()
        file_path, _ = QFileDialog.getOpenFileName(self, " Выберите файл pcap ", "",
                                                   "Файл PCAP (*.pcap);;Все файлы (*)", options=options)
        if file_path:  # Проверка, что пользователь выбрал файл
            file_size = os.path.getsize(file_path)
            if file_size > 100 * 1024 * 1024:  # Проверяем, что файл больше 100 МБ
                message = QMessageBox(self)
                message.setIcon(QMessageBox.Warning)
                message.setWindowTitle("Предупреждение")
                message.setText("Файл pcap больше 100 Mb, время на обработку может быть увеличено...")
                message.setStyleSheet("color: white; background-color: black;")  # Настройка стиля
                message.exec_()
            self.file_path = file_path  # Сохраняем путь к файлу для дальнейшего использования
            self.folder = path.dirname(file_path) # Определение папки, содержащей файл
            self.name_file = path.basename(file_path)
            self.log_input_text.insertPlainText(f"Выбран файл: {self.file_path}\n\n")

    # Функция для выполнения операций по нажатию кнопки button_clear
    def on_button_clear_click(self):
        self.output_table_61850.setRowCount(0) # Очистить таблицу
        self.output_table_error_61851.setRowCount(0) # Очистить таблицу
        self.log_input_text.clear()
        self.warning_input_text.clear()

    # Функция для выполнения операций по нажатию кнопки button_analysis_start
    @Slot()
    def on_button_analysis_start(self):
        self.output_table_61850.setRowCount(0)  # Очистить таблицу
        self.output_table_error_61851.setRowCount(0)  # Очистить таблицу
        self.log_input_text.clear()
        self.warning_input_text.clear()
        # self.ui.progressBar_info.setValue(0)
        self.pcap_thread.set_params(self.file_path)
        self.pcap_thread.start()
        self.pcap_thread.stop_requested = False
        self.log_input_text.insertPlainText(f"Процесс анализа pcap файла {self.file_path} запущен.\n")
        self.log_input_text.insertPlainText("----------------------------------------------------------"
                                            "----------------------------------------------------------\n")

    @Slot()
    def on_pcap_thread_finished(self):
        self.log_input_text.insertPlainText("----------------------------------------------------------"
                                            "----------------------------------------------------------\n")
        self.log_input_text.insertPlainText(f"Процесс анализа pcap файла {self.file_path} завершён\n")

    @Slot()
    def on_button_exel(self):
        dataframe1 = self.info_to_dataframe(self.output_table_61850)
        dataframe2 = self.info_to_dataframe(self.output_table_error_61851)
        self.export_info_to_excel(dataframe1, dataframe2)

    def info_to_dataframe(self, QTableWidget):
        rows = QTableWidget.rowCount()
        cols = QTableWidget.columnCount()

        headers = [QTableWidget.horizontalHeaderItem(j).text() for j in range(cols)]

        data = []
        for i in range(rows):
            row_data = [QTableWidget.item(i, j).text() if QTableWidget.item(i, j) is not None else "" for j in
                        range(cols)]
            data.append(row_data)

        df = pd.DataFrame(data, columns=headers)
        return df

    def export_info_to_excel(self, dataframe1, dataframe2):
        excel_filename = f"61850_9_2_pcap_{self.name_file}.xlsx"
        full_path = os.path.join(self.folder, excel_filename)

        # Создаем новую книгу
        book = Workbook()

        # Сбрасываем активный лист, чтобы он не создался автоматически
        book.remove(book.active)

        # Создаем лист для первой таблицы
        sheet1_name = '61850_9_2'
        sheet1 = book.create_sheet(sheet1_name, index=0)
        # Заполняем лист данными из первой таблицы
        self.fill_sheet_with_data(sheet1, dataframe1)

        # Создаем лист для второй таблицы с ошибками
        sheet2_name = 'Ошибки'
        sheet2 = book.create_sheet(sheet2_name, index=1)
        # Заполняем лист данными из второй таблицы
        self.fill_sheet_with_data(sheet2, dataframe2)

        # Сохраняем книгу в файл
        book.save(full_path)
        self.log_input_text.insertPlainText("----------------------------------------------------------"
                                            "----------------------------------------------------------\n")
        self.log_input_text.insertPlainText(f"Создан файл {excel_filename} в директории {self.folder}\n")
        self.log_input_text.insertPlainText("----------------------------------------------------------"
                                            "----------------------------------------------------------\n")

    def fill_sheet_with_data(self, sheet, dataframe):
        # Копируем данные DataFrame в лист
        for row in dataframe_to_rows(dataframe, index=False, header=True):
            sheet.append(row)

        # Авторазмер ячеек по содержимому и рамки для всех ячеек
        for column in sheet.columns:
            max_length = max((len(str(cell.value)) for cell in column if cell.value is not None), default=0)
            adjusted_width = max_length + 2
            sheet.column_dimensions[column[0].column_letter].width = adjusted_width

            for cell in column:
                cell.border = Border(left=Side(border_style='thin'), right=Side(border_style='thin'),
                                     top=Side(border_style='thin'), bottom=Side(border_style='thin'))
                # Применяем жирный шрифт к ячейкам в первой строке
                if cell.row == 1:
                    cell.font = Font(bold=True)
        # Добавляем фильтр ко всем ячейкам
        sheet.auto_filter.ref = sheet.dimensions

    @Slot()
    def on_button_pcap_stop_click(self):
        if self.pcap_thread.isRunning():
            self.pcap_thread.stop_pcap_Thread()
            self.text_61850.insertPlainText(f"Процесс анализа pcap файла {self.file_path} завершён пользователем\n\n")

    @Slot(list, list)
    def update_table_error_and_warning(self, table_error, table_warning):
        # Очистка таблицы перед добавлением новых данных
        self.output_table_error_61851.setRowCount(0)

        # Объединение списков ошибок и предупреждений для упрощения обработки
        combined_data = table_error + table_warning

        if not combined_data:
            # Если нет данных, добавляем одну строку с сообщением
            self.output_table_error_61851.insertRow(0)
            self.output_table_error_61851.setItem(0, 0, QTableWidgetItem("None"))
            self.warning_input_text.insertPlainText("Количество ошибок: 0\n")
            self.warning_input_text.insertPlainText("----------------------------------------------------------"
                                                    "----------------------------------------------------------\n")
            self.warning_input_text.insertPlainText("Количество предупреждений: 0\n")
            self.warning_input_text.insertPlainText("----------------------------------------------------------"
                                                    "----------------------------------------------------------\n")
        else:
            # Итерация по объединенному списку данных
            for data_for_row in combined_data:
                # Получение текущего количества строк
                current_row_count = self.output_table_error_61851.rowCount()
                # Вставка новой строки в конец таблицы
                self.output_table_error_61851.insertRow(current_row_count)

                # Заполнение строки данными
                for col_index, cell_data in enumerate(data_for_row):
                    self.output_table_error_61851.setItem(current_row_count, col_index,
                                                          QTableWidgetItem(str(cell_data)))

            # Автоматическое изменение размера столбцов для содержимого
            self.output_table_error_61851.resizeColumnsToContents()

            # Обновление текста с количеством ошибок и предупреждений
            total_errors = len(table_error)
            total_warnings = len(table_warning)
            self.warning_input_text.insertPlainText(f"Количество ошибок: {total_errors}\n")
            self.warning_input_text.insertPlainText("----------------------------------------------------------"
                                                "----------------------------------------------------------\n")
            self.warning_input_text.insertPlainText(f"Количество предупреждений: {total_warnings}\n")
            self.warning_input_text.insertPlainText("----------------------------------------------------------"
                                                    "----------------------------------------------------------\n")


    @Slot(list)
    def update_table_pcap(self, table_data):
        # Очистка таблицы перед добавлением новых данных, если это необходимо
        self.output_table_61850.setRowCount(0)

        # Проверка на пустой список
        if not table_data:
            # Если нет данных, добавляем одну строку с сообщением
            self.output_table_61850.insertRow(0)
            self.output_table_61850.setItem(0, 0, QTableWidgetItem("SV потоков не обнаружено"))
        else:
            # Итерация по всем строкам данных
            for data_for_row in table_data:
                # Получение текущего количества строк
                current_row_count = self.output_table_61850.rowCount()
                # Вставка новой строки в конец таблицы
                self.output_table_61850.insertRow(current_row_count)

                # Заполнение строки данными
                for col_index, cell_data in enumerate(data_for_row):
                    self.output_table_61850.setItem(current_row_count, col_index, QTableWidgetItem(str(cell_data)))

        # Автоматическое изменение размера столбцов для содержимого
        self.output_table_61850.resizeColumnsToContents()

    @Slot(str)
    def handle_error(self, error_message):
        # Добавление текста ошибки в QTextEdit
        self.log_input_text.insertPlainText("----------------------------------------------------------"
                                            "----------------------------------------------------------\n")
        self.log_input_text.insertPlainText("Ошибка //debug// : " + error_message + "\n")
        self.log_input_text.insertPlainText("----------------------------------------------------------"
                                            "----------------------------------------------------------\n")

    @Slot(str)
    def memory_use_update(self, memory_updated):
        # Добавление текста ОЗУ в QTextEdit
        memory_str = f"{memory_updated:.2f} MB"
        self.log_input_text.insertPlainText("----------------------------------------------------------"
                                            "----------------------------------------------------------\n")
        self.log_input_text.insertPlainText("Использовано памяти ОЗУ : " + memory_str + "\n")

    @Slot(str)
    def time_use_update(self, time_updated):
        # Добавление текста времени в QTextEdit
        time_str = f"{time_updated:.2f} секунд"
        self.log_input_text.insertPlainText("Время на обработку файла вышло : " + time_str + "\n")
        self.log_input_text.insertPlainText("----------------------------------------------------------"
                                            "----------------------------------------------------------\n")
class PCAPThread(QThread):
    info_updated = Signal(list)
    table_updated = Signal(list, list)
    warning_updated = Signal(list)
    error_occurred = Signal(str)
    memory_updated = Signal(float)
    time_updated = Signal(float)
    progress_updated = Signal(int)
    finished = Signal()
    log_contents = ""

    def __init__(self, main_window):
        super(PCAPThread, self).__init__()
        self.main_window = main_window
        self.file_path = None
        self.stop_requested = False

    def set_params(self, file_path):
        self.file_path = file_path

    def run(self):
        try:
            if self.stop_requested == True:
                return
            table_info, table_error, table_warning, memory_usage, time = pcap_sv_module.start_pcap_analysis(self.file_path)
            # print(messages)
            self.info_updated.emit(table_info)
            self.table_updated.emit(table_error, table_warning)
            self.memory_updated.emit(memory_usage)
            self.time_updated.emit(time)
        except Exception as e:
            self.error_occurred.emit(str(e))
        # self.finished.emit()

    def update_progress(self, progress):
        self.progress_updated.emit(progress)

    def get_log_contents(self):
        return self.log_contents

    def stop_pcap_Thread(self):
        self.stop_requested = True