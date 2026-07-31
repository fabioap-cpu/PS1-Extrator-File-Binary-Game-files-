import sys
import io
import os
import re
import struct
import hashlib
import ctypes
from ctypes import c_char_p, c_int, c_void_p, c_uint32, POINTER, Structure, c_uint64, c_uint8, pointer
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QHBoxLayout, QPushButton, QTreeView, QFileDialog, 
                             QMessageBox, QLabel, QStyle, QMenu, QTabWidget, QComboBox)
from PyQt6.QtGui import QStandardItemModel, QStandardItem, QFont
from PyQt6.QtCore import Qt

TRANSLATIONS = {
    'pt': {
        'title': 'Explorador e Extrator de PS1 (.CUE / .BIN / .CHD)',
        'tab_explorer': 'Explorador',
        'tab_options': 'Opções / Sobre',
        'btn_open': ' Abrir Ficheiro .CUE / .BIN / .CHD',
        'btn_extract': ' Extrair Tudo',
        'status_none': 'Nenhum ficheiro carregado.',
        'status_ready': 'Pronto',
        'status_calc_hash': 'A calcular hashes MD5 e SHA-1... (Isto pode demorar)',
        'status_proc': "A processar '{}'...",
        'status_success': "Carregado com sucesso: {}",
        'status_error': 'Erro ao processar',
        'info_format': 'Formato: PS1 Mode 2/2352 | Tamanho: {:.2f} MB\n',
        'info_sys': 'Sistema: {} | Volume (Jogo ID): {}\n',
        'info_hash': 'MD5: {} | SHA-1: {}',
        'info_unknown': 'Desconhecido',
        'info_unavail': 'Informação Indisponível: {}',
        'err_title': 'Erro',
        'warn_title': 'Aviso',
        'succ_title': 'Sucesso',
        'err_not_found': 'O ficheiro BIN referenciado não foi encontrado:\n{}',
        'err_no_bin': 'Não foi possível encontrar a referência ao ficheiro BIN no .CUE.',
        'err_proc_cue': 'Erro ao processar o ficheiro CUE:\n{}',
        'err_read': 'Erro ao ler a imagem do disco:\n{}',
        'err_map': 'Não foi possível mapear a estrutura ISO9660. Formato não suportado ou ficheiro corrompido.',
        'err_invalid_vol': 'Assinatura ISO9660 (Primary Volume Descriptor) não encontrada.',
        'err_select_item': 'Por favor, selecione um ficheiro ou pasta para extrair.',
        'err_save_file': 'Erro ao guardar ficheiro:\n{}',
        'err_save_folder': 'Erro ao extrair pasta:\n{}',
        'err_ext_all': 'Erro a extrair tudo:\n{}',
        'err_ext_folder': 'Erro a extrair pasta:\n{}',
        'err_ext_file': 'Não foi possível extrair:\n{}',
        'warn_sel_first': 'Selecione um ficheiro na árvore primeiro.',
        'warn_sel_file': 'Selecione um ficheiro individual para extrair.',
        'succ_ext_all': 'Todos os ficheiros foram extraídos com sucesso!',
        'succ_ext_folder': "Pasta '{}' extraída com sucesso!",
        'succ_ext_file': "Ficheiro '{}' extraído!",
        'msg_success_title': 'Sucesso',
        'msg_success_file': "Ficheiro '{}' extraído com sucesso!",
        'msg_success_folder': "Pasta '{}' extraída com sucesso!",
        'msg_success_all': 'Todos os ficheiros extraídos com sucesso!',
        'ctx_extract': 'Extrair Selecionado',
        'dlg_open': 'Selecionar Ficheiro de Jogo PS1',
        'dlg_ext_all': 'Selecionar Pasta de Destino para Extrair Tudo',
        'dlg_ext_folder': "Selecionar Pasta de Destino para Extrair '{}'",
        'dlg_ext_file': 'Extrair Ficheiro',
        'filter': 'Ficheiros PS1 (*.cue *.bin *.chd);;Todos os Ficheiros (*.*)',
        'dev_by': 'Desenvolvido por Fábio AP (Fábio Palhota)',
        'lbl_lang': 'Idioma da Interface:',
        'about_ps1': ('Este programa foi concebido para ler e extrair jogos de PlayStation 1 (PS1) de forma rápida e direta. '
                      'Ele analisa o formato original dos discos de PS1, permitindo-lhe explorar os ficheiros internos '
                      'e extraí-los sem depender de ferramentas antigas ou conversores adicionais.')
    },
    'en': {
        'title': 'PS1 Explorer & Extractor (.CUE / .BIN / .CHD)',
        'tab_explorer': 'Explorer',
        'tab_options': 'Options / About',
        'btn_open': ' Open .CUE / .BIN / .CHD File',
        'btn_extract': ' Extract All',
        'status_none': 'No file loaded.',
        'status_ready': 'Ready',
        'status_calc_hash': 'Calculating MD5 and SHA-1 hashes... (This might take a while)',
        'status_proc': "Processing '{}'...",
        'status_success': "Successfully loaded: {}",
        'status_error': 'Error during processing',
        'info_format': 'Format: PS1 Mode 2/2352 | Size: {:.2f} MB\n',
        'info_sys': 'System: {} | Volume (Game ID): {}\n',
        'info_hash': 'MD5: {} | SHA-1: {}',
        'info_unknown': 'Unknown',
        'info_unavail': 'Information Unavailable: {}',
        'err_title': 'Error',
        'warn_title': 'Warning',
        'succ_title': 'Success',
        'err_not_found': 'The referenced BIN file was not found:\n{}',
        'err_no_bin': 'Could not find a BIN file reference in the .CUE.',
        'err_proc_cue': 'Error processing CUE file:\n{}',
        'err_read': 'Error reading disk image:\n{}',
        'err_map': 'Could not map ISO9660 structure. Unsupported format or corrupted file.',
        'err_invalid_vol': 'ISO9660 Signature (Primary Volume Descriptor) not found.',
        'err_select_item': 'Please select a file or folder to extract.',
        'err_save_file': 'Error saving file:\n{}',
        'err_save_folder': 'Error extracting folder:\n{}',
        'err_ext_all': 'Error extracting all:\n{}',
        'err_ext_folder': 'Error extracting folder:\n{}',
        'err_ext_file': 'Could not extract:\n{}',
        'warn_sel_first': 'Select a file in the tree first.',
        'warn_sel_file': 'Select an individual file to extract.',
        'succ_ext_all': 'All files extracted successfully!',
        'succ_ext_folder': "Folder '{}' extracted successfully!",
        'succ_ext_file': "File '{}' extracted!",
        'msg_success_title': 'Success',
        'msg_success_file': "File '{}' extracted successfully!",
        'msg_success_folder': "Folder '{}' extracted successfully!",
        'msg_success_all': 'All files extracted successfully!',
        'ctx_extract': 'Extract Selected',
        'dlg_open': 'Select PS1 Game File',
        'dlg_ext_all': 'Select Destination Folder to Extract All',
        'dlg_ext_folder': "Select Destination Folder to Extract '{}'",
        'dlg_ext_file': 'Extract File',
        'filter': 'PS1 Files (*.cue *.bin *.chd);;All Files (*.*)',
        'dev_by': 'Developed by Fábio AP (Fábio Palhota)',
        'lbl_lang': 'Interface Language:',
        'about_ps1': ('This program is designed to quickly and directly read and extract PlayStation 1 (PS1) games. '
                      'It parses the original format of PS1 discs, allowing you to explore the internal files '
                      'and extract them without relying on legacy tools or additional converters.')
    }
}

class CHDHeader(Structure):
    _fields_ = [
        ("length", c_uint32),
        ("version", c_uint32),
        ("flags", c_uint32),
        ("compression", c_uint32 * 4),
        ("hunkbytes", c_uint32),
        ("totalhunks", c_uint32),
        ("logicalbytes", c_uint64),
        ("metaoffset", c_uint64),
        ("mapoffset", c_uint64),
        ("md5", c_uint8 * 16),
        ("parentmd5", c_uint8 * 16),
        ("sha1", c_uint8 * 20),
        ("rawsha1", c_uint8 * 20),
        ("parentsha1", c_uint8 * 20),
        ("unitbytes", c_uint32),
        ("unitcount", c_uint64),
        ("hunkcount", c_uint32),
        ("mapentrybytes", c_uint32),
        ("rawmap", c_void_p),
        ("obsolete_cylinders", c_uint32),
        ("obsolete_sectors", c_uint32),
        ("obsolete_heads", c_uint32),
        ("obsolete_hunksize", c_uint32),
    ]

class LeitorCHD:
    def __init__(self, caminho_chd):
        self.caminho = caminho_chd
        try:
            self.lib = ctypes.CDLL(os.path.join(os.path.dirname(os.path.abspath(__file__)), "libchdr.dll"))
        except OSError:
            raise Exception("Não foi possível carregar 'libchdr.dll'. Certifique-se de que o ficheiro está na mesma pasta.")

        self.lib.chd_open.argtypes = [c_char_p, c_int, c_void_p, POINTER(c_void_p)]
        self.lib.chd_open.restype = c_int

        self.lib.chd_get_header.argtypes = [c_void_p]
        self.lib.chd_get_header.restype = POINTER(CHDHeader)

        self.lib.chd_read.argtypes = [c_void_p, c_uint32, c_void_p]
        self.lib.chd_read.restype = c_int

        self.lib.chd_close.argtypes = [c_void_p]
        self.lib.chd_close.restype = None

        self.chd_ptr = c_void_p()
        err = self.lib.chd_open(self.caminho.encode('utf-8'), 1, None, ctypes.byref(self.chd_ptr))
        if err != 0:
            raise Exception(f"Erro ao abrir o ficheiro CHD (Código: {err})")

        self.header = self.lib.chd_get_header(self.chd_ptr).contents
        self.hunk_size = self.header.hunkbytes
        self.logical_bytes = self.header.logicalbytes
        self.hunk_buffer = ctypes.create_string_buffer(self.hunk_size)

    def close(self):
        if self.chd_ptr:
            self.lib.chd_close(self.chd_ptr)
            self.chd_ptr = None

    def read_sector(self, lba):
        # Cada sector de PS1 em CHDs é geralmente guardado de forma bruta (2448 bytes)
        # O offset do payload de dados na Frame 2/2352 começa no byte 24
        sector_size = 2448 if self.header.unitbytes == 2448 else 2352
        byte_offset = lba * sector_size
        hunk_num = byte_offset // self.hunk_size
        hunk_offset = byte_offset % self.hunk_size
        
        err = self.lib.chd_read(self.chd_ptr, hunk_num, self.hunk_buffer)
        if err != 0:
            raise Exception(f"Erro a ler o Hunk {hunk_num} do CHD.")
            
        data = self.hunk_buffer.raw[hunk_offset : hunk_offset + sector_size]
        # Return only the ISO9660 payload (2048 bytes) starting at offset 24
        return data[24 : 24 + 2048]

class LeitorISO9660:
    def __init__(self, fp=None, leitor_chd=None, lang='pt'):
        self.fp = fp
        self.leitor_chd = leitor_chd
        self.sys_id = ""
        self.vol_id = ""
        self.root_dir_record = None
        self.lang = lang
        self.parse_pvd()

    def tr(self, key):
        return TRANSLATIONS[self.lang][key]

    def _ler_dados_logicos(self, lba, size):
        if self.leitor_chd:
            # Ler dados de uma fonte CHD
            buf = bytearray()
            sectores_a_ler = (size + 2047) // 2048
            for i in range(sectores_a_ler):
                setor = self.leitor_chd.read_sector(lba + i)
                buf.extend(setor)
            return bytes(buf[:size])
        else:
            # Ler dados de uma fonte BIN
            self.fp.seek(lba * 2048)
            return self.fp.read(size)

    def parse_pvd(self):
        # O Primary Volume Descriptor (PVD) fica no Sector 16
        pvd_data = self._ler_dados_logicos(16, 2048)
        
        if pvd_data[1:6] != b'CD001':
            raise ValueError(self.tr('err_invalid_vol'))
            
        self.sys_id = pvd_data[8:40].decode('utf-8', errors='ignore').strip()
        self.vol_id = pvd_data[40:72].decode('utf-8', errors='ignore').strip()
        
        # O registo do diretório raiz começa no offset 156
        self.root_dir_record = pvd_data[156:156+34]
        
    def _parse_directory_record(self, data, offset=0):
        length = data[offset]
        if length == 0:
            return None, 0
            
        extent_lba = struct.unpack('<I', data[offset+2:offset+6])[0]
        data_length = struct.unpack('<I', data[offset+10:offset+14])[0]
        flags = data[offset+25]
        is_dir = bool(flags & 0x02)
        
        name_len = data[offset+32]
        name_bytes = data[offset+33:offset+33+name_len]
        
        if name_bytes == b'\x00':
            name = '.'
        elif name_bytes == b'\x01':
            name = '..'
        else:
            name = name_bytes.decode('utf-8', errors='ignore').split(';')[0]
            
        return {
            'name': name,
            'lba': extent_lba,
            'size': data_length,
            'is_dir': is_dir
        }, length
        
    def list_children(self, dir_record_dict):
        lba = dir_record_dict['lba']
        size = dir_record_dict['size']
        
        dir_data = self._ler_dados_logicos(lba, size)
        
        children = []
        offset = 0
        while offset < size:
            if dir_data[offset] == 0:
                rem = 2048 - (offset % 2048)
                offset += rem
                continue
                
            record, record_len = self._parse_directory_record(dir_data, offset)
            if not record:
                break
                
            if record['name'] not in ('.', '..'):
                children.append(record)
                
            offset += record_len
            
        return children
        
    def get_root_record(self):
        record, _ = self._parse_directory_record(self.root_dir_record)
        return record
        
    def get_file_content(self, buffer_saida, lba, size):
        buffer_saida.write(self._ler_dados_logicos(lba, size))


class CustomTreeView(QTreeView):
    def mousePressEvent(self, event):
        super().mousePressEvent(event)
        index = self.indexAt(event.pos())
        if not index.isValid():
            self.clearSelection()
            self.setCurrentIndex(index) # index here is invalid, which clears the current item

class ExtratorPS1App(QMainWindow):
    def __init__(self):
        super().__init__()
        self.lang = 'pt'
        self.resize(800, 600)
        
        self.iso_bytes = None
        self.iso_parser = None
        self.caminho_bin_atual = ""
        
        self.init_ui()
        self.update_texts()

    def tr(self, key):
        return TRANSLATIONS[self.lang][key]

    def init_ui(self):
        widget_central = QWidget()
        self.setCentralWidget(widget_central)
        layout_principal = QVBoxLayout(widget_central)

        self.tab_widget = QTabWidget()
        layout_principal.addWidget(self.tab_widget)

        # Tab 1: Explorador
        self.tab_explorador = QWidget()
        layout_explorador = QVBoxLayout(self.tab_explorador)
        
        layout_botoes = QHBoxLayout()
        self.btn_abrir = QPushButton()
        self.btn_abrir.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogOpenButton))
        self.btn_abrir.clicked.connect(self.abrir_ficheiro_bin)
        
        self.btn_extrair = QPushButton()
        self.btn_extrair.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DialogSaveButton))
        self.btn_extrair.setEnabled(False)
        self.btn_extrair.clicked.connect(self.extrair_tudo)
        
        layout_botoes.addWidget(self.btn_abrir)
        layout_botoes.addWidget(self.btn_extrair)
        layout_botoes.addStretch()
        layout_explorador.addLayout(layout_botoes)

        self.lbl_status = QLabel()
        self.lbl_status.setStyleSheet("color: gray;")
        layout_explorador.addWidget(self.lbl_status)

        self.lbl_info = QLabel()
        self.lbl_info.setStyleSheet("color: #0088cc; font-weight: bold;")
        self.lbl_info.setWordWrap(True)
        layout_explorador.addWidget(self.lbl_info)

        self.tree_view = CustomTreeView()
        self.tree_view.setHeaderHidden(True)
        self.tree_view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree_view.customContextMenuRequested.connect(self.abrir_menu_contexto)
        layout_explorador.addWidget(self.tree_view)

        self.modelo = QStandardItemModel()
        self.tree_view.setModel(self.modelo)
        
        self.tab_widget.addTab(self.tab_explorador, "")

        # Tab 2: Opções / Sobre
        self.tab_opcoes = QWidget()
        layout_opcoes = QVBoxLayout(self.tab_opcoes)
        
        layout_lang = QHBoxLayout()
        self.lbl_lang_text = QLabel()
        self.cb_lang = QComboBox()
        self.cb_lang.addItem("Português (PT-PT)", "pt")
        self.cb_lang.addItem("English (EN)", "en")
        self.cb_lang.currentIndexChanged.connect(self.mudar_idioma)
        
        layout_lang.addWidget(self.lbl_lang_text)
        layout_lang.addWidget(self.cb_lang)
        layout_lang.addStretch()
        layout_opcoes.addLayout(layout_lang)
        
        layout_opcoes.addSpacing(20)
        
        self.lbl_sobre_ps1 = QLabel()
        self.lbl_sobre_ps1.setWordWrap(True)
        self.lbl_sobre_ps1.setStyleSheet("background-color: #2b2b2b; color: #dddddd; padding: 15px; border-radius: 5px;")
        layout_opcoes.addWidget(self.lbl_sobre_ps1)

        layout_opcoes.addStretch()
        
        self.lbl_dev = QLabel()
        font_dev = QFont()
        font_dev.setPointSize(10)
        font_dev.setItalic(True)
        self.lbl_dev.setFont(font_dev)
        self.lbl_dev.setAlignment(Qt.AlignmentFlag.AlignRight)
        self.lbl_dev.setStyleSheet("color: #888888; padding: 10px;")
        layout_opcoes.addWidget(self.lbl_dev)
        
        self.tab_widget.addTab(self.tab_opcoes, "")
        
    def update_texts(self):
        self.setWindowTitle(self.tr('title'))
        self.tab_widget.setTabText(0, self.tr('tab_explorer'))
        self.tab_widget.setTabText(1, self.tr('tab_options'))
        
        self.btn_abrir.setText(self.tr('btn_open'))
        self.btn_extrair.setText(self.tr('btn_extract'))
        
        if not self.caminho_bin_atual:
            self.lbl_status.setText(self.tr('status_none'))
            
        self.lbl_lang_text.setText(self.tr('lbl_lang'))
        self.lbl_sobre_ps1.setText(self.tr('about_ps1'))
        self.lbl_dev.setText(self.tr('dev_by'))

    def mudar_idioma(self, index):
        self.lang = self.cb_lang.itemData(index)
        self.update_texts()

    def abrir_ficheiro_bin(self):
        caminho_ficheiro, _ = QFileDialog.getOpenFileName(
            self, self.tr('dlg_open'), "", self.tr('filter')
        )
        
        if not caminho_ficheiro:
            return

        caminho_leitura = caminho_ficheiro
        eh_chd = caminho_ficheiro.lower().endswith('.chd')

        # Fechar parser anterior se houver
        if hasattr(self, 'chd_handler') and self.chd_handler:
            self.chd_handler.close()
            self.chd_handler = None

        if caminho_ficheiro.lower().endswith('.cue'):
            try:
                with open(caminho_ficheiro, 'r', encoding='utf-8', errors='ignore') as f:
                    conteudo_cue = f.read()
                
                match = re.search(r'FILE\s+"([^"]+)"\s+BINARY', conteudo_cue, re.IGNORECASE)
                if not match:
                    match = re.search(r'FILE\s+([^\s]+)\s+BINARY', conteudo_cue, re.IGNORECASE)

                if match:
                    nome_bin = match.group(1)
                    dir_cue = os.path.dirname(caminho_ficheiro)
                    caminho_leitura = os.path.join(dir_cue, nome_bin)
                    
                    if not os.path.exists(caminho_leitura):
                        QMessageBox.critical(self, self.tr('err_title'), self.tr('err_not_found').format(caminho_leitura))
                        return
                else:
                    QMessageBox.critical(self, self.tr('err_title'), self.tr('err_no_bin'))
                    return
            except Exception as e:
                QMessageBox.critical(self, self.tr('err_title'), self.tr('err_proc_cue').format(str(e)))
                return

        self.lbl_status.setText(self.tr('status_calc_hash'))
        QApplication.processEvents()
        
        try:
            md5_hash = hashlib.md5()
            sha1_hash = hashlib.sha1()
            
            with open(caminho_leitura, "rb") as f:
                for chunk in iter(lambda: f.read(4 * 1024 * 1024), b""):
                    md5_hash.update(chunk)
                    sha1_hash.update(chunk)
                    QApplication.processEvents()
                    
            md5_hex = md5_hash.hexdigest()
            sha1_hex = sha1_hash.hexdigest()
        except Exception as e:
            md5_hex = "Erro"
            sha1_hex = "Erro"

        self.lbl_status.setText(self.tr('status_proc').format(os.path.basename(caminho_leitura)))
        QApplication.processEvents()

        try:
            self.caminho_bin_atual = caminho_leitura
            
            if eh_chd:
                self.chd_handler = LeitorCHD(caminho_leitura)
                self.iso_parser = LeitorISO9660(leitor_chd=self.chd_handler, lang=self.lang)
            else:
                SECTOR_SIZE = 2352
                DATA_SIZE = 2048
                DATA_OFFSET = 24

                buffer_iso = io.BytesIO()
                
                with open(caminho_leitura, "rb") as f:
                    while True:
                        setor = f.read(SECTOR_SIZE)
                        if not setor:
                            break
                        
                        if len(setor) >= DATA_OFFSET + DATA_SIZE:
                            buffer_iso.write(setor[DATA_OFFSET : DATA_OFFSET + DATA_SIZE])
                        elif len(setor) == DATA_SIZE:
                            buffer_iso.write(setor)
                
                buffer_iso.seek(0)
                self.iso_parser = LeitorISO9660(fp=buffer_iso, lang=self.lang)
            
            self.modelo.clear()
            item_raiz = self.modelo.invisibleRootItem()
            
            root_record = self.iso_parser.get_root_record()
            self.popular_arvore(item_raiz, root_record)
            
            if item_raiz.rowCount() == 0:
                raise ValueError(self.tr('err_map'))
                
            self.btn_extrair.setEnabled(True)
            nome_ficheiro = os.path.basename(caminho_ficheiro)
            self.lbl_status.setText(self.tr('status_success').format(nome_ficheiro))
            
            try:
                tamanho_mb = os.path.getsize(caminho_leitura) / (1024 * 1024)
                sys_id = self.iso_parser.sys_id
                vol_id = self.iso_parser.vol_id
                
                info_texto = self.tr('info_format').format(tamanho_mb)
                info_texto += self.tr('info_sys').format(sys_id if sys_id else self.tr('info_unknown'), vol_id if vol_id else self.tr('info_unknown'))
                info_texto += self.tr('info_hash').format(md5_hex, sha1_hex)
                self.lbl_info.setText(info_texto)
            except Exception as e:
                self.lbl_info.setText(self.tr('info_unavail').format(e))
            
        except Exception as e:
            QMessageBox.critical(self, self.tr('err_title'), self.tr('err_read').format(str(e)))
            self.lbl_status.setText(self.tr('status_error'))
            self.lbl_info.setText("")
            self.btn_extrair.setEnabled(False)
            self.modelo.clear()

    def popular_arvore(self, item_pai, dir_record):
        try:
            for filho in self.iso_parser.list_children(dir_record):
                nome_limpo = filho['name']
                
                item = QStandardItem(nome_limpo)
                
                item.setData(filho, Qt.ItemDataRole.UserRole)
                
                if filho['is_dir']:
                    item.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_DirIcon))
                    item.setData(True, Qt.ItemDataRole.UserRole + 1)
                    self.popular_arvore(item, filho)
                else:
                    item.setIcon(self.style().standardIcon(QStyle.StandardPixmap.SP_FileIcon))
                    item.setData(False, Qt.ItemDataRole.UserRole + 1)
                    
                item_pai.appendRow(item)
        except Exception as e:
            print("Erro ao popular arvore:", e)

    def abrir_menu_contexto(self, position):
        index = self.tree_view.indexAt(position)
        if not index.isValid():
            return
            
        menu = QMenu()
        acao_extrair = menu.addAction(self.tr('ctx_extract'))
        acao = menu.exec(self.tree_view.viewport().mapToGlobal(position))
        
        if acao == acao_extrair:
            self.extrair_item(index)

    def extrair_recursivamente(self, item_raiz, pasta_destino):
        for row in range(item_raiz.rowCount()):
            item = item_raiz.child(row)
            record = item.data(Qt.ItemDataRole.UserRole)
            eh_diretorio = item.data(Qt.ItemDataRole.UserRole + 1)
            nome = item.text()
            
            caminho_atual = os.path.join(pasta_destino, nome)
            
            if eh_diretorio:
                os.makedirs(caminho_atual, exist_ok=True)
                self.extrair_recursivamente(item, caminho_atual)
            else:
                buffer_saida = io.BytesIO()
                self.iso_parser.get_file_content(buffer_saida, record['lba'], record['size'])
                with open(caminho_atual, "wb") as f_out:
                    f_out.write(buffer_saida.getvalue())

    def extrair_tudo(self):
        pasta_destino = QFileDialog.getExistingDirectory(self, self.tr('dlg_ext_all'))
        if not pasta_destino:
            return
            
        try:
            item_raiz = self.modelo.invisibleRootItem()
            self.extrair_recursivamente(item_raiz, pasta_destino)
            QMessageBox.information(self, self.tr('succ_title'), self.tr('succ_ext_all'))
        except Exception as e:
            QMessageBox.critical(self, self.tr('err_title'), self.tr('err_ext_all').format(str(e)))

    def extrair_item(self, index):
        item = self.modelo.itemFromIndex(index)
        record = item.data(Qt.ItemDataRole.UserRole)
        eh_diretorio = item.data(Qt.ItemDataRole.UserRole + 1)
        nome_item = item.text()

        if eh_diretorio:
            pasta_destino = QFileDialog.getExistingDirectory(self, self.tr('dlg_ext_folder').format(nome_item))
            if not pasta_destino:
                return
                
            pasta_alvo = os.path.join(pasta_destino, nome_item)
            os.makedirs(pasta_alvo, exist_ok=True)
            try:
                self.extrair_recursivamente(item, pasta_alvo)
                QMessageBox.information(self, self.tr('succ_title'), self.tr('succ_ext_folder').format(nome_item))
            except Exception as e:
                QMessageBox.critical(self, self.tr('err_title'), self.tr('err_ext_folder').format(str(e)))
        else:
            caminho_destino, _ = QFileDialog.getSaveFileName(self, self.tr('dlg_ext_file'), nome_item)
            if not caminho_destino:
                return

            try:
                buffer_saida = io.BytesIO()
                self.iso_parser.get_file_content(buffer_saida, record['lba'], record['size'])
                
                with open(caminho_destino, "wb") as f_out:
                    f_out.write(buffer_saida.getvalue())
                    
                QMessageBox.information(self, self.tr('succ_title'), self.tr('succ_ext_file').format(nome_item))
            except Exception as e:
                QMessageBox.critical(self, self.tr('err_title'), self.tr('err_ext_file').format(str(e)))

if __name__ == "__main__":
    app = QApplication(sys.argv)
    janela = ExtratorPS1App()
    janela.show()
    sys.exit(app.exec())
