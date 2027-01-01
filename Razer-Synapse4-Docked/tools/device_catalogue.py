"""Read-only extraction evidence. Keep catalog membership separate from server history."""
from collections import Counter, defaultdict

# Hardware IDs in the extraction. A product directory can also be a connection.
HARDWARE_IDS = frozenset("""
0007 0013 0014 0015 0016 001F 0020 0021 0024 0025 0029 002A 002B 002C 002E 002F
0031 0032 0033 0034 0035 0036 0037 0038 0039 003C 003E 003F 0040 0041 0042 0043
0044 0045 0048 0049 004A 004C 004D 004E 004F 0054 0056 005B 005E 005F 0064 0065
0067 0068 0069 006A 006B 006C 006E 007B 007C 007D 0082 0083 0088 008E 008F 0090
0092 0094 0095 0099 009A 009B 009C 009D 009F 00A4 00A5 00A6 00A7 00A8 00A9 00AA
00AB 00AC 00AF 00B0 00B1 00B3 00B4 00B5 00B6 00B7 00B8 00B9 00BA 00BE 00BF 00C0
00C1 00C4 00C5 00CC 00CD 00CE 00CF 00D3 00D4 00D5 00D6 00D7 00D8 00DA 00DB 00DC
00DE 00DF 00E2 00E3 00E4 00E7 00E8 00E9 00EA 00EB 00EC 00F1 0109 010B 010D 010E
010F 0110 0111 0113 0114 0116 0118 0119 011A 011B 011C 011D 011E 011F 0201 0202
0204 0205 0206 0207 0208 020D 020E 020F 0210 0214 0215 0217 0218 0219 021A 021B
021F 0220 0224 0225 022D 022F 0232 0248 0249 0258 025A 025B 025C 0266 0271 0272
0277 0278 027B 0290 0291 0292 0296 0297 0298 02A6 02B3 02B4 02B5 02B9 02BA 02BB
02C9 02CA 02CC 02CD 02CE 02D2 02D3 02D4 02D5 02D6 02D7 02DA 02F4 02F5 02F6 0301
0501 0502 0503 0504 0506 0507 0508 050D 050F 0510 0514 0521 0529 052A 0601 0900
0A02 0A14 0A15 0A29 0A2E 0D00 0E01 0F00 0F01 0F03 0F07 0F19 B005 B006 B007 B008
B00A B00B B00C
""".split())

SOURCE_ROLES = {
    'Dongle': (
        '00A4 00B3 00B4 02F5 '
    ).split(),
    'Dongle, Pairing buddy': (
        '007D 0090 009A 00A6 00A8 00AB 00B0 00B7 00B9 00BF 00C1 00C5 00CD 00CF 00D4 00D7 '
        '00DB 00DF 00E3 00E8 00EA 00F1 025C 0271 027B 0290 0296 02BA 02C9 02D2 02D5 02DA '
        'B005 B007 B00B '
    ).split(),
    'Dongle, Pairing buddy, Sibling': (
        '0094 009C 00B8 '
    ).split(),
    'Pairing buddy': (
        '007B 0083 0088 009F 0249 '
    ).split(),
    'Pairing buddy, Product': (
        '0013 '
    ).split(),
    'Pairing buddy, Sibling': (
        '00B5 02D4 '
    ).split(),
    'Product': (
        '0007 0014 0015 0016 001F 0020 0021 0024 0025 0029 002A 002B 002C 002E 002F 0031 '
        '0032 0033 0034 0035 0036 0037 0038 0039 003C 003E 003F 0040 0041 0042 0043 0044 '
        '0045 0048 0049 004A 004C 004D 004E 004F 0054 0056 005B 005E 005F 0109 010B 010D '
        '010E 010F 0110 0111 0113 0114 0116 0118 0119 011A 011B 011C 011D 011E 011F 0201 '
        '0202 0204 0205 0206 0207 0208 020D 020E 020F 0210 0214 0215 0217 0218 0219 021A '
        '021B 021F 0220 0224 0225 022D 022F 0232 0501 0502 0503 0504 0506 0507 0508 050D '
        '050F 0510 0514 0529 052A 0601 0900 0A02 0A14 0A15 0A29 0A2E 0D00 0E01 0F00 0F01 '
        '0F03 0F07 '
    ).split(),
    'Sibling': (
        '007C 008E 008F 0092 0095 009B 009D 00A5 00A7 00AA 00AC 00AF 00B1 00B6 00BE 00C0 '
        '00C4 00CC 00CE 00D3 00D5 00D6 00D8 00DA 00DC 00DE 00E2 00E4 00E7 00EB 00EC 0258 '
        '025A 025B 0272 0277 0278 0291 0292 0297 0298 02B9 02BB 02CA 02CC 02CD 02CE 02D3 '
        '02D6 02D7 02F4 02F6 B006 B008 B00A B00C '
    ).split(),
}

ALTERNATE_NAMES = {
    '0020': ['Razer Abyssus 1800 Taobao'],
    '0034': ['Razer Taipan', 'Razer Taipan Lenovo', 'Razer Taipan ORIGIN PC Edition', 'Razer Taipan Team Evil Geniuses', 'Razer Taipan White', "Razer Taipan Xiantu 2 Collector's Edition"],
    '0037': ['Razer DeathAdder Blue Edition', 'Razer DeathAdder Team Counter Logic Gaming', 'World of Tanks Razer DeathAdder'],
    '0038': ['Razer DeathAdder 1800 CrossFire 2014 Edition', "Razer DeathAdder 1800 NZ Collector's Edition", 'Razer DeathAdder 1800 White Edition'],
    '0040': ['Razer Naga 2014', 'Razer Naga 2014 Left-Handed Edition', 'Razer Naga Blue Resources'],
    '0042': ['Razer Abyssus 2014'],
    '0043': ['Razer DeathAdder Chroma', 'Razer DeathAdder Chroma Overwatch', 'Razer DeathAdder Chroma Team Liquid Edition', 'Razer DeathAdder CoD Black Ops 3', 'Tomb Raider Razer DeathAdder Chroma'],
    '004E': ['Razer Taipan 3500 Special Edition'],
    '0054': ['Razer DeathAdder 3500'],
    '005F': ['Razer DeathAdder 2000 Crossfire Edition', 'Razer DeathAdder 2000 White Edition'],
    '007D': ['RAZER DEATHADDER V2 PRO GENSHIN IMPACT EDITION'],
    '0094': ['RAZER OROCHI V2 CUSTOMS EDITION', 'RAZER OROCHI V2 CUSTOMS WHITE EDITION', 'RAZER OROCHI V2 MINIONS EDITION', 'RAZER OROCHI V2 POKÉMON EDITION', 'RAZER OROCHI V2 QUARTZ EDITION', 'RAZER OROCHI V2 ROBLOX EDITION', 'RAZER OROCHI V2 STRIKE EDITION', 'RAZER OROCHI V2 WHITE EDITION'],
    '009C': ['RAZER DEATHADDER V2 X HYPERSPEED CUSTOMS EDITION', 'RAZER DEATHADDER V2 X HYPERSPEED QUARTZ EDITION'],
    '00A6': ['RAZER VIPER V2 PRO WHITE EDITION'],
    '00AB': ['Razer Basilisk V3 Pro White Edition'],
    '00B0': ['Razer Cobra Pro White Edition'],
    '00B7': ['RAZER DEATHADDER V3 PRO WHITE EDITION'],
    '00BF': ['RAZER DEATHADDER V4 PRO WHITE EDITION'],
    '00C1': ['Razer Viper V3 Pro Esport Green Edition', 'Razer Viper V3 Pro Faker Edition', 'Razer Viper V3 Pro Sentinels Edition', 'Razer Viper V3 Pro White Edition', 'Razer | Pokémon Pikachu Edition Wireless Mouse', 'Razer | Pokémon Gengar Edition Wireless Mouse'],
    '00CD': ['RAZER BASILISK V3 PRO 35K WHITE EDITION'],
    '00CF': ['Razer HyperFlux V2 Cloth Edition'],
    '00D7': ['Razer Basilisk V3 Pro 35K Phantom Black Edition', 'Razer Basilisk V3 Pro 35K Phantom White Edition'],
    '00E3': ['Razer Basilisk V4 Pro White Edition'],
    '00EA': ['Razer Basilisk V4 HyperSpeed White Edition'],
    '011A': ['Razer BlackWidow Ultimate 2013', 'Razer BlackWidow Ultimate 2014 Edition', 'Razer BlackWidow Ultimate 2014 Stealth Edition', 'Razer BlackWidow Ultimate Blue Edition', 'Razer BlackWidow Ultimate CLG Edition', 'Razer BlackWidow Ultimate DNF Edition', 'Razer BlackWidow Ultimate ORIGIN PC Edition', 'Razer BlackWidow Ultimate SE 2013', 'Razer BlackWidow Ultimate Team Evil Geniuses'],
    '011B': ['Razer BlackWidow 2014 Edition', 'Razer BlackWidow 2014 Stealth Edition'],
    '011C': ['Razer BlackWidow TE 2014 Stealth Edition', 'Razer BlackWidow TE Team LGD', 'Razer BlackWidow Tournament Edition', 'Razer BlackWidow Tournament Edition Green', 'Razer BlackWidow Tournament Edition Orange', 'Razer BlackWidow Tournament SE'],
    '0201': ['Razer Tartarus Blue Edition'],
    '0207': ['Razer Orbweaver Chroma Stealth'],
    '0214': ['Razer BlackWidow Ultimate 2016', 'Razer BlackWidow Ultimate 2016 V2', 'Razer BlackWidow Ultimate 2017', 'Razer BlackWidow Ultimate Stealth 2016', 'Razer BlackWidow Ultimate Stealth 2016 V2'],
    '0215': ['Razer Core V2'],
    '0271': ['RAZER BLACKWIDOW V3 MINI HYPERSPEED PHANTOM EDITION'],
    '0510': ['Razer Kraken 7.1 V2 Gunmetal', 'Razer Kraken 7.1 V2 Mercury', 'Razer Kraken 7.1 V2 Oval Edition'],
    '0A02': ['Razer ManOWar Edition'],
    '0A29': ['Razer Wolverine V2 White'],
    '0A2E': ['Razer Wolverine V2 Chroma White'],
}

# Each immutable digest identifies one record. Offset selects the original URL of that record.
# Manifest SHA-256, source URL offset, package SHA-256, package URL offset, field, declared version.
DECLARATIONS = (
    ('32bb5ccd49a9e4bd60df3b72fbd78c53e82e5359c977886dc89c32e919ac414d', 0, '377dcb2f4de7bd19c444629e8eb2b50ca2a678a06185f25fad254596034b9b1e', 0, 'resourceManifest.resources[0]', '1.1.2.0'),
    ('f3e9c9f8feea1c9d60a37dd9e542bf14e48664edba57663e6dc9a2778c9c3f20', 0, '377dcb2f4de7bd19c444629e8eb2b50ca2a678a06185f25fad254596034b9b1e', 0, 'resources[0]', '1.1.2.0'),
    ('1b394645fbb5518c1a03363481803e0bbdc58e1c35c5b9c2d213c0784cf00bee', 0, '377dcb2f4de7bd19c444629e8eb2b50ca2a678a06185f25fad254596034b9b1e', 0, 'resourceManifest.resources[0]', '1.1.2.0'),
    ('80566483aadee03a966a4659d3c35da76586ff4ebff89dc93608e3b56b8cf6b1', 0, 'a13ebbdfb62c56005d7d76be5a4a15b301d3f6b6e577858042f793f017a34801', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('03d8bd800802110411731c11a360fdfb88565f345fb6febdc0dd84c4fda49a84', 0, 'a13ebbdfb62c56005d7d76be5a4a15b301d3f6b6e577858042f793f017a34801', 0, 'resources[0]', '0.1.2.0'),
    ('37669bfbcc5a0871fc5f47ec9887a89bb444cd491bc9b95ab4d9f7c79a48a3c0', 0, 'a13ebbdfb62c56005d7d76be5a4a15b301d3f6b6e577858042f793f017a34801', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('6904321660f13ca954fabb1736e1338c588d6880b632df8147ea202c32eab994', 0, 'd785f07d4aae15c5c3ce6490eaae9c518b71a60f3f0d53d726d0187c96642a28', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('4c49a3f241bb9e6b720ab05417b5321861e177ba066e0d9219b015c9307d2526', 0, 'd785f07d4aae15c5c3ce6490eaae9c518b71a60f3f0d53d726d0187c96642a28', 0, 'resources[0]', '0.1.2.0'),
    ('394e958dc3c3ec77e783da125e3fe98299aa9c608c9732f0f67c2a05a462fefe', 0, '6003fef707d9b3f065b862386ea5f9341f3e46f708d39ae3416f208b38a38c2c', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('0297b25cdab7878966faa889699980b8f80712b9308162153fefcb30314f7cdf', 0, '6003fef707d9b3f065b862386ea5f9341f3e46f708d39ae3416f208b38a38c2c', 0, 'resources[0]', '0.1.2.0'),
    ('0297b25cdab7878966faa889699980b8f80712b9308162153fefcb30314f7cdf', 0, '6003fef707d9b3f065b862386ea5f9341f3e46f708d39ae3416f208b38a38c2c', 0, 'resources[0]', '0.1.2.0'),
    ('9196ea199672463bb2a719e4a87e3b589b07fd38db12b390056e99b9f5299b08', 0, '6003fef707d9b3f065b862386ea5f9341f3e46f708d39ae3416f208b38a38c2c', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('6830354d441562083a648077f2b4fa00aa630f6078e86160b8d964426a3c69a4', 0, '6003fef707d9b3f065b862386ea5f9341f3e46f708d39ae3416f208b38a38c2c', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('1e6162557c0dd463c711cd9375a238912c04269b7f0ef4b2238d838f309d7cf9', 0, '6003fef707d9b3f065b862386ea5f9341f3e46f708d39ae3416f208b38a38c2c', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('cf0e65876f3f5c2f3be411e0a2672f98b6cdd0092ac4f9e9a1fbfa94cb35fc61', 0, '302b4ab125e11ce18c42e21e009b11753af3ec5478ac339585e108350a69134b', 0, 'resourceManifest.resources[0]', '0.1.0.0'),
    ('522d1f0da9ecdefbb4a952b70b0ebfdf412dc58ed4db898690e824c142427d61', 0, '302b4ab125e11ce18c42e21e009b11753af3ec5478ac339585e108350a69134b', 0, 'resources[0]', '0.1.0.0'),
    ('641783374d2d3eb52476b8a7c6c15b87b12b4be197253b7a241e0c43fe3e9ec5', 0, '302b4ab125e11ce18c42e21e009b11753af3ec5478ac339585e108350a69134b', 0, 'resourceManifest.resources[0]', '0.1.0.0'),
    ('921f929b5b3ff482d89b9916a0f18376a0409a74859af1341ef5e8b5c470e321', 0, '10ec1bde88fa1cd7f84d641a5ab209456e185a7d882937ddd94c8a493b4f2a39', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('b7f33f6857712bd76787abdf30360ac7a974a578ceb83f5d05096774f7951f67', 0, '10ec1bde88fa1cd7f84d641a5ab209456e185a7d882937ddd94c8a493b4f2a39', 0, 'resources[0]', '0.1.2.0'),
    ('7de2bcfbe9826da2c577e50772662701af93a67f38857037b5ef5bdab9439702', 0, '10ec1bde88fa1cd7f84d641a5ab209456e185a7d882937ddd94c8a493b4f2a39', 0, 'resourceManifest.resources[0]', '1.0.0.71'),
    ('ba0fa6a284f5a2df86fe4be54ccc8cfa950be73cdcd522021b2d735701f8c70c', 0, '5acc731a3d33becf5beae76b7b9cadfd5934afdb17ca905e2b7612ad8cb846c9', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('658d813dff741a3e7f0059df6452e899d6414a67d46f79cf679a817b57e29aba', 0, '5acc731a3d33becf5beae76b7b9cadfd5934afdb17ca905e2b7612ad8cb846c9', 0, 'resources[0]', '0.1.2.0'),
    ('d41062aa0d67d7ccb085ffbfb7c34935cc3dacc624acbce8d79e8452ce22782a', 0, '5acc731a3d33becf5beae76b7b9cadfd5934afdb17ca905e2b7612ad8cb846c9', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('f423251495c3d0f6522984339c0e9c3305d7a90d7d296bccdb6cfdd52dc69c20', 0, 'e09599fcc40f1002d3942cc7b172b3b13072b3155e26a1d6eb42c7d455ee46a4', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('043bb9e582eed2f81106f67b5f9b4b51e66a23bb900d1297865d85418dbbf9d5', 0, 'e09599fcc40f1002d3942cc7b172b3b13072b3155e26a1d6eb42c7d455ee46a4', 0, 'resources[0]', '0.1.2.0'),
    ('70519b1fedb489a17dc24ac9c57d60fc0cb96e303a04647c2fffd2a8173a486a', 0, 'e09599fcc40f1002d3942cc7b172b3b13072b3155e26a1d6eb42c7d455ee46a4', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('0160f15e31f847e9049bba0c24b8af85b8dd14c7e8f59d698905e944d3d48364', 0, 'b5eeaf3fb8c12da56a85f947c069b13732170e01dadaff7ef77db94a78d24a2d', 0, 'resourceManifest.resources[0]', '0.1.5.0'),
    ('0160f15e31f847e9049bba0c24b8af85b8dd14c7e8f59d698905e944d3d48364', 0, '45312f551827697f5795229a03e25cba5e53cdda6235d7b539e81e3474d74902', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('483f54edee825ece3ced07ee4b65d0ffecbd893902157b56661095a992ae4e83', 0, 'b5eeaf3fb8c12da56a85f947c069b13732170e01dadaff7ef77db94a78d24a2d', 0, 'resources[0]', '0.1.5.0'),
    ('483f54edee825ece3ced07ee4b65d0ffecbd893902157b56661095a992ae4e83', 0, '45312f551827697f5795229a03e25cba5e53cdda6235d7b539e81e3474d74902', 0, 'resources[1]', '0.1.2.0'),
    ('b11dc7bd58be1bf519cd045ad6621de0a871d02e7c94c2bf19504d8613cf57e4', 0, 'b5eeaf3fb8c12da56a85f947c069b13732170e01dadaff7ef77db94a78d24a2d', 0, 'resourceManifest.resources[0]', '0.1.5.0'),
    ('b11dc7bd58be1bf519cd045ad6621de0a871d02e7c94c2bf19504d8613cf57e4', 0, '45312f551827697f5795229a03e25cba5e53cdda6235d7b539e81e3474d74902', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('a21d78ce661ea8c58ad583efabb5cf862a92296fcc264a1c694ffbeacd995aa7', 0, '8efecf77cb673c11a6eb23822bf022ed5d8864b07dd884eb6f35be22facc7d4c', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('a21d78ce661ea8c58ad583efabb5cf862a92296fcc264a1c694ffbeacd995aa7', 0, 'f6222979598b0b1e004e817a88109bc7cc50ce96ef0723a1d8892dde955a00bc', 0, 'resourceManifest.resources[1]', '0.0.8.0'),
    ('1549b2b08c44223b7b8cf00084193950a362253b5eeab4484bb3f3f531dcfc77', 0, '8efecf77cb673c11a6eb23822bf022ed5d8864b07dd884eb6f35be22facc7d4c', 0, 'resources[0]', '0.1.2.0'),
    ('1549b2b08c44223b7b8cf00084193950a362253b5eeab4484bb3f3f531dcfc77', 0, 'f6222979598b0b1e004e817a88109bc7cc50ce96ef0723a1d8892dde955a00bc', 0, 'resources[1]', '0.0.8.0'),
    ('15b5db2f7acc69a7dd9e30619cfef3519f92d90d1bb6c1edd9ebeb93c3b8ad9a', 0, '8efecf77cb673c11a6eb23822bf022ed5d8864b07dd884eb6f35be22facc7d4c', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('15b5db2f7acc69a7dd9e30619cfef3519f92d90d1bb6c1edd9ebeb93c3b8ad9a', 0, 'f6222979598b0b1e004e817a88109bc7cc50ce96ef0723a1d8892dde955a00bc', 0, 'resourceManifest.resources[1]', '0.0.8.0'),
    ('01d8eaf11c71de72cdae5b6a89bca2bffdba22c3ad90dfb30116767c343d5259', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resourceManifest.resources[0]', '3.2.3.0'),
    ('01d8eaf11c71de72cdae5b6a89bca2bffdba22c3ad90dfb30116767c343d5259', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('01d8eaf11c71de72cdae5b6a89bca2bffdba22c3ad90dfb30116767c343d5259', 0, '5de7cbbcdb0ddb70e5622d6570fb2debb5186ae1182e693d4f212e5df1ec835a', 0, 'resourceManifest.resources[2]', '1.1.42.1'),
    ('01d8eaf11c71de72cdae5b6a89bca2bffdba22c3ad90dfb30116767c343d5259', 0, '567d8d9b9a5c6072168119bcf36ee0774de245081b6360060d5b085ed5447442', 0, 'resourceManifest.resources[3]', '3.2.18.5'),
    ('53be99e859cc87d791ff9ebef525e4f6a2c909dec6417b5253c3eff3458a407f', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('53be99e859cc87d791ff9ebef525e4f6a2c909dec6417b5253c3eff3458a407f', 0, '3453230bf657100b7d58db612fb61de024882a96dfb8ffbfba1271b228011e25', 0, 'resources[1]', '1.0.1.1'),
    ('53be99e859cc87d791ff9ebef525e4f6a2c909dec6417b5253c3eff3458a407f', 0, 'ca3576d050fc068ab10728cac62bac89f7d3d36bc5be6f5f48c65b720ab7a314', 0, 'resources[2]', '3.0.25.0'),
    ('53be99e859cc87d791ff9ebef525e4f6a2c909dec6417b5253c3eff3458a407f', 0, '291c086f82c7dff341cb428dce82639e007ea865168d12195d21a50244e90813', 0, 'resources[3]', '1.0.27.1'),
    ('a08f648cc0f4913680b1911b3d64ac51f487e915799219cba0207a059c9e4fe0', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('a08f648cc0f4913680b1911b3d64ac51f487e915799219cba0207a059c9e4fe0', 0, '3453230bf657100b7d58db612fb61de024882a96dfb8ffbfba1271b228011e25', 0, 'resources[1]', '1.0.1.1'),
    ('a08f648cc0f4913680b1911b3d64ac51f487e915799219cba0207a059c9e4fe0', 0, 'ca3576d050fc068ab10728cac62bac89f7d3d36bc5be6f5f48c65b720ab7a314', 0, 'resources[2]', '3.0.25.0'),
    ('a08f648cc0f4913680b1911b3d64ac51f487e915799219cba0207a059c9e4fe0', 0, '291c086f82c7dff341cb428dce82639e007ea865168d12195d21a50244e90813', 0, 'resources[3]', '1.0.27.1'),
    ('466e509cd7687a606e8c4d463c3b0bc9e518c4d799c446dac8719e2f191958e0', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('466e509cd7687a606e8c4d463c3b0bc9e518c4d799c446dac8719e2f191958e0', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[1]', '3.2.3.0'),
    ('466e509cd7687a606e8c4d463c3b0bc9e518c4d799c446dac8719e2f191958e0', 0, '09a2b282c7f6012bf33598c9e376c4c1d37c17de784075e7a82dbcae5ca80521', 0, 'resources[2]', '3.2.18.0'),
    ('466e509cd7687a606e8c4d463c3b0bc9e518c4d799c446dac8719e2f191958e0', 0, '5de7cbbcdb0ddb70e5622d6570fb2debb5186ae1182e693d4f212e5df1ec835a', 0, 'resources[3]', '1.1.42.1'),
    ('a5ac46a99b18c194e36e2a1834c7f8c134ce8a0b8c953645da16357a7fc6fe89', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[0]', '3.2.3.0'),
    ('a5ac46a99b18c194e36e2a1834c7f8c134ce8a0b8c953645da16357a7fc6fe89', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[1]', '0.1.2.0'),
    ('a5ac46a99b18c194e36e2a1834c7f8c134ce8a0b8c953645da16357a7fc6fe89', 0, '5de7cbbcdb0ddb70e5622d6570fb2debb5186ae1182e693d4f212e5df1ec835a', 0, 'resources[2]', '1.1.42.1'),
    ('a5ac46a99b18c194e36e2a1834c7f8c134ce8a0b8c953645da16357a7fc6fe89', 0, '567d8d9b9a5c6072168119bcf36ee0774de245081b6360060d5b085ed5447442', 0, 'resources[3]', '3.2.18.5'),
    ('b9a0240464a5df874499ecf65b45224ae394737a7e6ec36deaa1166af8e29854', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('b9a0240464a5df874499ecf65b45224ae394737a7e6ec36deaa1166af8e29854', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[1]', '3.2.3.0'),
    ('b9a0240464a5df874499ecf65b45224ae394737a7e6ec36deaa1166af8e29854', 0, '91d555ce0d1dcdf2b62324f5fa18bc320ac8382ce2bccec000e204067b9558f8', 0, 'resources[2]', '3.2.11.0'),
    ('b9a0240464a5df874499ecf65b45224ae394737a7e6ec36deaa1166af8e29854', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[3]', '1.0.41.1'),
    ('2552f2387993788bfbff44ee3296fd8be3ba7f81154baf3aa8b3b0d1ca93074b', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('2552f2387993788bfbff44ee3296fd8be3ba7f81154baf3aa8b3b0d1ca93074b', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[1]', '3.2.3.0'),
    ('2552f2387993788bfbff44ee3296fd8be3ba7f81154baf3aa8b3b0d1ca93074b', 0, '91d555ce0d1dcdf2b62324f5fa18bc320ac8382ce2bccec000e204067b9558f8', 0, 'resources[2]', '3.2.11.0'),
    ('2552f2387993788bfbff44ee3296fd8be3ba7f81154baf3aa8b3b0d1ca93074b', 0, '5de7cbbcdb0ddb70e5622d6570fb2debb5186ae1182e693d4f212e5df1ec835a', 0, 'resources[3]', '1.1.42.1'),
    ('c616b72dc246aa6e9bf8a5d099eba6616e79b16c6fe6ea0ee14f9b6302292c95', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('c616b72dc246aa6e9bf8a5d099eba6616e79b16c6fe6ea0ee14f9b6302292c95', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[1]', '3.2.3.0'),
    ('c616b72dc246aa6e9bf8a5d099eba6616e79b16c6fe6ea0ee14f9b6302292c95', 0, '083df40ac3b75afc78364294312a93a0a8230d46b6a2ab3e1b1cad48158a2cfb', 0, 'resources[2]', '3.2.12.0'),
    ('c616b72dc246aa6e9bf8a5d099eba6616e79b16c6fe6ea0ee14f9b6302292c95', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[3]', '1.0.41.1'),
    ('5c237532464529da476a6894490bac28728196a9f94042c4ef6a04d5d8a996d4', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('5c237532464529da476a6894490bac28728196a9f94042c4ef6a04d5d8a996d4', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[1]', '3.2.3.0'),
    ('5c237532464529da476a6894490bac28728196a9f94042c4ef6a04d5d8a996d4', 0, '96c9ddfb316c39bbd0a42010774ebe6a48a5613b8ea9fac7ce3d33a503acac40', 0, 'resources[2]', '3.2.13.0'),
    ('5c237532464529da476a6894490bac28728196a9f94042c4ef6a04d5d8a996d4', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[3]', '1.0.41.1'),
    ('bbf0161d6c3e2175a20878ed3f651392b0ec978178bbb8e4bcf81e66dba42bd2', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('bbf0161d6c3e2175a20878ed3f651392b0ec978178bbb8e4bcf81e66dba42bd2', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[1]', '3.2.3.0'),
    ('bbf0161d6c3e2175a20878ed3f651392b0ec978178bbb8e4bcf81e66dba42bd2', 0, '7bcdf5db5a76fc9c5959a3a8c543c77106ce4db6fdbb135fd89e5b813bd2cb11', 0, 'resources[2]', '3.2.14.0'),
    ('bbf0161d6c3e2175a20878ed3f651392b0ec978178bbb8e4bcf81e66dba42bd2', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[3]', '1.0.41.1'),
    ('6304115d76f3141e7437dd92eb4feddbfef8367cdbf4bdacfa00c9f154d674a3', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('6304115d76f3141e7437dd92eb4feddbfef8367cdbf4bdacfa00c9f154d674a3', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[1]', '3.2.3.0'),
    ('6304115d76f3141e7437dd92eb4feddbfef8367cdbf4bdacfa00c9f154d674a3', 0, '73dc416149ada65c57277ee842d1a56c7531ada1affe975e26e2325aa3288037', 0, 'resources[2]', '3.2.15.0'),
    ('6304115d76f3141e7437dd92eb4feddbfef8367cdbf4bdacfa00c9f154d674a3', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[3]', '1.0.41.1'),
    ('263b0eafdbedd33b452cffc876381de9f4669d0dcfc77ed9ff291a1d7cab6b1f', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('263b0eafdbedd33b452cffc876381de9f4669d0dcfc77ed9ff291a1d7cab6b1f', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[1]', '3.2.3.0'),
    ('263b0eafdbedd33b452cffc876381de9f4669d0dcfc77ed9ff291a1d7cab6b1f', 0, '4c6bec20ce083f8fd46b78b20c0c2db60138a39bd07bb582b1fa5a74a8175af5', 0, 'resources[2]', '3.2.16.0'),
    ('263b0eafdbedd33b452cffc876381de9f4669d0dcfc77ed9ff291a1d7cab6b1f', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[3]', '1.0.41.1'),
    ('1d980252a0616e84831dbc574026dfe2c0fbd7c02992ae084ea3aefd93ec2b2a', 0, '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec', 0, 'resources[0]', '0.1.2.0'),
    ('1d980252a0616e84831dbc574026dfe2c0fbd7c02992ae084ea3aefd93ec2b2a', 0, '03fbe15ca2737711177310065ffbad76b1bb31e2665da228855b0e47064bfd21', 0, 'resources[1]', '3.2.3.0'),
    ('1d980252a0616e84831dbc574026dfe2c0fbd7c02992ae084ea3aefd93ec2b2a', 0, 'cc1bd47c5744209be246231c0c322edc88a5298b8f631dff6db9fbd92190495a', 0, 'resources[2]', '3.2.17.0'),
    ('1d980252a0616e84831dbc574026dfe2c0fbd7c02992ae084ea3aefd93ec2b2a', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[3]', '1.0.41.1'),
    ('fefd8ca08b89b57be44b04c9e2746782fd1dc73c4f600e8d4ca32038cab031e4', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resourceManifest.resources[0]', '3.2.3.0'),
    ('fefd8ca08b89b57be44b04c9e2746782fd1dc73c4f600e8d4ca32038cab031e4', 0, '5de7cbbcdb0ddb70e5622d6570fb2debb5186ae1182e693d4f212e5df1ec835a', 0, 'resourceManifest.resources[1]', '1.1.42.1'),
    ('fefd8ca08b89b57be44b04c9e2746782fd1dc73c4f600e8d4ca32038cab031e4', 0, 'e79f4d415c6c2eb0b90fc7740c5b23fd433214eac2e47f671acbd063021d4200', 0, 'resourceManifest.resources[2]', '3.2.18.5'),
    ('c3670601485db9bce9768fa3d4191a665aa7209ae1e2f3c4fee60b8da1c0ca59', 0, 'd6983e3f862220e905331cef71d5577bbdef319bd4b25889bfe311c26cabe91a', 0, 'resources[0]', '3.0.36.0'),
    ('c3670601485db9bce9768fa3d4191a665aa7209ae1e2f3c4fee60b8da1c0ca59', 0, '17297e0b88b8b02b910f2b3336ce06e3361a307f8b6870d48e62c0c0245c366a', 0, 'resources[1]', '3.0.36.0'),
    ('c3670601485db9bce9768fa3d4191a665aa7209ae1e2f3c4fee60b8da1c0ca59', 0, '2bd469d4c73dd76d416b498af907c0bc58bc64255ee9854bf821c65e02244e53', 0, 'resources[2]', '1.0.24.1'),
    ('334d1586f4abefaf8b5992d4590462fde34f4cf9178563261511f409971b4182', 0, 'd6983e3f862220e905331cef71d5577bbdef319bd4b25889bfe311c26cabe91a', 0, 'resources[0]', '3.0.36.0'),
    ('334d1586f4abefaf8b5992d4590462fde34f4cf9178563261511f409971b4182', 0, '17297e0b88b8b02b910f2b3336ce06e3361a307f8b6870d48e62c0c0245c366a', 0, 'resources[1]', '3.0.36.0'),
    ('334d1586f4abefaf8b5992d4590462fde34f4cf9178563261511f409971b4182', 0, 'a1362b485ecf97ef6744b70665d9c9f66d6e136f0e1b7f6e1cae35172afacdf5', 0, 'resources[2]', '1.0.26.1'),
    ('a59868d82576486b02bd5ae85f724386ffa22a94a0aecf7e294e91b21f7d4475', 0, 'a1a3b3496ee5eb1466e5d6c490cbfca778ee068364fd3690ea44c080479e6252', 0, 'resources[0]', '3.2.3.200'),
    ('a59868d82576486b02bd5ae85f724386ffa22a94a0aecf7e294e91b21f7d4475', 0, '17297e0b88b8b02b910f2b3336ce06e3361a307f8b6870d48e62c0c0245c366a', 0, 'resources[1]', '3.0.36.0'),
    ('a59868d82576486b02bd5ae85f724386ffa22a94a0aecf7e294e91b21f7d4475', 0, 'a1362b485ecf97ef6744b70665d9c9f66d6e136f0e1b7f6e1cae35172afacdf5', 0, 'resources[2]', '1.0.26.1'),
    ('37308617751a3ea5347a4792682b9c563fa28e069a90c3f130926ff1311aaa45', 0, '80efd9e00dba9ebcb4e8a0e28ee1cbcc6a2c5d930c2d5c05f5d2c208130f5985', 0, 'resources[0]', '3.2.10.0'),
    ('37308617751a3ea5347a4792682b9c563fa28e069a90c3f130926ff1311aaa45', 0, '17297e0b88b8b02b910f2b3336ce06e3361a307f8b6870d48e62c0c0245c366a', 0, 'resources[1]', '3.0.36.0'),
    ('37308617751a3ea5347a4792682b9c563fa28e069a90c3f130926ff1311aaa45', 0, 'd6f20f1f3fe8b58fbe087cceb6a03ad2da614388f1fc911591442093aab0cc7e', 0, 'resources[2]', '1.0.38.1'),
    ('ef81a8034217a6914776f260f6aa2f499ccd4d078abfd4c6aebc3d0ec46b4e44', 0, 'b40bf5d3fbbad8974e5f377c79503768785cb431a6935c528cbe7c704a3fc5f2', 0, 'resources[0]', '3.2.11.0'),
    ('ef81a8034217a6914776f260f6aa2f499ccd4d078abfd4c6aebc3d0ec46b4e44', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[1]', '3.2.3.0'),
    ('ef81a8034217a6914776f260f6aa2f499ccd4d078abfd4c6aebc3d0ec46b4e44', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[2]', '1.0.41.1'),
    ('1b9ad687cf50cb575bfaac2c33a65104b7817c6130481a00aa3b70d984fd6e28', 0, 'd237ef65424cc3aa07d31f1a9fd58647365896009acccdc3cf0da4a004ac80e8', 0, 'resources[0]', '3.2.17.0'),
    ('1b9ad687cf50cb575bfaac2c33a65104b7817c6130481a00aa3b70d984fd6e28', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[1]', '3.2.3.0'),
    ('1b9ad687cf50cb575bfaac2c33a65104b7817c6130481a00aa3b70d984fd6e28', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[2]', '1.0.41.1'),
    ('915ab63bf7371f2a4365823a0dda6b6c4978762ffb4ba934775e1dc794b2865a', 0, 'ead505a9edf8791a8eac14518da3601113f08f08d2e07f3e8bbe75e60ae018dd', 0, 'resources[0]', '3.2.18.0'),
    ('915ab63bf7371f2a4365823a0dda6b6c4978762ffb4ba934775e1dc794b2865a', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[1]', '3.2.3.0'),
    ('915ab63bf7371f2a4365823a0dda6b6c4978762ffb4ba934775e1dc794b2865a', 0, '5de7cbbcdb0ddb70e5622d6570fb2debb5186ae1182e693d4f212e5df1ec835a', 0, 'resources[2]', '1.1.42.1'),
    ('a48fc0cb80f8ccf020dd0cea841a8839cbede1210e0c6f827ca723ddbf0c7868', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[0]', '3.2.3.0'),
    ('a48fc0cb80f8ccf020dd0cea841a8839cbede1210e0c6f827ca723ddbf0c7868', 0, '5de7cbbcdb0ddb70e5622d6570fb2debb5186ae1182e693d4f212e5df1ec835a', 0, 'resources[1]', '1.1.42.1'),
    ('a48fc0cb80f8ccf020dd0cea841a8839cbede1210e0c6f827ca723ddbf0c7868', 0, 'e79f4d415c6c2eb0b90fc7740c5b23fd433214eac2e47f671acbd063021d4200', 0, 'resources[2]', '3.2.18.5'),
    ('814203246376885206ee0fc79ed6a00de32497a792bc24a94e0b7a081924a054', 0, '69d8f9de40725cc582cd15a4a14beb206692f49ca52929df52a47d5eeb7add60', 0, 'resources[0]', '3.2.11.1'),
    ('814203246376885206ee0fc79ed6a00de32497a792bc24a94e0b7a081924a054', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[1]', '3.2.3.0'),
    ('814203246376885206ee0fc79ed6a00de32497a792bc24a94e0b7a081924a054', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[2]', '1.0.41.1'),
    ('f8fcc4843fef13a9445812b8793886cc48bafd2058fbcdc443b352a067d64190', 0, 'ebe2cf77083437e6821aeabbc99ed9e72271929c669b85c15a052e27f179b35c', 0, 'resources[0]', '3.2.12.0'),
    ('f8fcc4843fef13a9445812b8793886cc48bafd2058fbcdc443b352a067d64190', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[1]', '3.2.3.0'),
    ('f8fcc4843fef13a9445812b8793886cc48bafd2058fbcdc443b352a067d64190', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[2]', '1.0.41.1'),
    ('66e88bc517129194804f91de9bd2d398cdd776b79ded80bf18e7ffbf609ba455', 0, 'ebe2cf77083437e6821aeabbc99ed9e72271929c669b85c15a052e27f179b35c', 0, 'resources[0]', '3.2.12.0'),
    ('66e88bc517129194804f91de9bd2d398cdd776b79ded80bf18e7ffbf609ba455', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[1]', '3.2.3.0'),
    ('66e88bc517129194804f91de9bd2d398cdd776b79ded80bf18e7ffbf609ba455', 0, '5de7cbbcdb0ddb70e5622d6570fb2debb5186ae1182e693d4f212e5df1ec835a', 0, 'resources[2]', '1.1.42.1'),
    ('3c1a0e29f3da35f0a360daa74b7777d427c88bbad2074be34ff98f63e2d14783', 0, '26b2b5aefdf57f243bcb6bd2246e613b16e494b320c6afef11b75ecc5d9a92ff', 0, 'resources[0]', '3.2.14.0'),
    ('3c1a0e29f3da35f0a360daa74b7777d427c88bbad2074be34ff98f63e2d14783', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[1]', '3.2.3.0'),
    ('3c1a0e29f3da35f0a360daa74b7777d427c88bbad2074be34ff98f63e2d14783', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[2]', '1.0.41.1'),
    ('71499dd4e47570fe866ea457bc85937a98328a24843a8a061e47cf2487c10143', 0, '67b68f323ed33ab7545be12e8289bf1a1b9b9ec2c4cecf9dcac396d249e3d625', 0, 'resources[0]', '3.2.15.0'),
    ('71499dd4e47570fe866ea457bc85937a98328a24843a8a061e47cf2487c10143', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[1]', '3.2.3.0'),
    ('71499dd4e47570fe866ea457bc85937a98328a24843a8a061e47cf2487c10143', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[2]', '1.0.41.1'),
    ('d21524387230d39fc3b976c0ee53195a3a079d2326ea7c909f7f25bff29095bd', 0, 'ac46431ad29bed8856415460b4c5f3e8a445e16ebfa5e275cecad71379a9df7c', 0, 'resources[0]', '3.2.16.0'),
    ('d21524387230d39fc3b976c0ee53195a3a079d2326ea7c909f7f25bff29095bd', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 0, 'resources[1]', '3.2.3.0'),
    ('d21524387230d39fc3b976c0ee53195a3a079d2326ea7c909f7f25bff29095bd', 0, '6bc578f0d03845dd22e04668e79098be9573e1c388ab0d1776b3bf022303a046', 0, 'resources[2]', '1.0.41.1'),
    ('550c38050a7a10e0b1d21c4271cd44e2361157a44599d47fd5d8789b9ce723f1', 0, '4a0c434814f06013673992e071bc51ddf02ab793f462a64d95764ae543b31878', 0, 'resourceManifest.resources[0]', '3.2.3.110'),
    ('550c38050a7a10e0b1d21c4271cd44e2361157a44599d47fd5d8789b9ce723f1', 0, 'e61e03f6f5d5594f48185c79048b5b6f62c3b26b64d506061e68ff3a639ace40', 1, 'resourceManifest.resources[1]', '3.2.3.0'),
    ('550c38050a7a10e0b1d21c4271cd44e2361157a44599d47fd5d8789b9ce723f1', 0, 'd6f20f1f3fe8b58fbe087cceb6a03ad2da614388f1fc911591442093aab0cc7e', 1, 'resourceManifest.resources[2]', '1.0.42.1'),
    ('ff7315dd5a72441eb4cb6deec33c7aa0bb47631179c97a5c9fa19972e0a41e14', 0, '563c693f579c29a6ddf1dd0783e7a7c9d547dbf3c4360922550a25055797c768', 0, 'resourceManifest.resources[0]', '0.1.5.0'),
    ('ff7315dd5a72441eb4cb6deec33c7aa0bb47631179c97a5c9fa19972e0a41e14', 0, '07fa4dc2f954524a4968fefce4f3f1986d98857063a902479aa7f6251d98a959', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('7f9a87627baedc10a55f41d0c00dc93dadd409338cd901a9f194ecd494fc75f7', 0, '563c693f579c29a6ddf1dd0783e7a7c9d547dbf3c4360922550a25055797c768', 0, 'resources[0]', '0.1.5.0'),
    ('7f9a87627baedc10a55f41d0c00dc93dadd409338cd901a9f194ecd494fc75f7', 0, '07fa4dc2f954524a4968fefce4f3f1986d98857063a902479aa7f6251d98a959', 0, 'resources[1]', '0.1.2.0'),
    ('b593dfd966d8f31807fb81f5b283943ec888be01dc99ba85b4f267d7bbaf4fc9', 0, '563c693f579c29a6ddf1dd0783e7a7c9d547dbf3c4360922550a25055797c768', 0, 'resourceManifest.resources[0]', '0.1.5.0'),
    ('b593dfd966d8f31807fb81f5b283943ec888be01dc99ba85b4f267d7bbaf4fc9', 0, '07fa4dc2f954524a4968fefce4f3f1986d98857063a902479aa7f6251d98a959', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('bd55065eff7725b5a7fe0d51a33f43a517dacd30a1ce8b63b18d4531d22c3a41', 0, 'b55a4169c2b402f6f61a68f4863a8a26546e73994b8e270d752caec054dc41d2', 0, 'resourceManifest.resources[0]', '0.1.6.0'),
    ('bd55065eff7725b5a7fe0d51a33f43a517dacd30a1ce8b63b18d4531d22c3a41', 0, '64e2ea00e2ee22ac36663b2631bf14985c607d54d13b1d504d292ece54e68761', 0, 'resourceManifest.resources[1]', '0.1.5.0'),
    ('ff93578687da19b42476a8f0d948974ab63104a3d85dd9f10976e66c11699d3d', 0, 'b55a4169c2b402f6f61a68f4863a8a26546e73994b8e270d752caec054dc41d2', 0, 'resources[0]', '0.1.6.0'),
    ('ff93578687da19b42476a8f0d948974ab63104a3d85dd9f10976e66c11699d3d', 0, '64e2ea00e2ee22ac36663b2631bf14985c607d54d13b1d504d292ece54e68761', 0, 'resources[1]', '0.1.5.0'),
    ('8289b065199289ccc53783e194d8365e216b1dbbef79d236b7a204a9cdd595b7', 0, 'b55a4169c2b402f6f61a68f4863a8a26546e73994b8e270d752caec054dc41d2', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('8289b065199289ccc53783e194d8365e216b1dbbef79d236b7a204a9cdd595b7', 0, '64e2ea00e2ee22ac36663b2631bf14985c607d54d13b1d504d292ece54e68761', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('e818fb2065b64b58c96d9c4fc5af5358461e5549aea1ea42a19e94c96eb60505', 0, '5c25ba25453f5f73175e0aa1f5812c3ea0e77ec3c5550f1301a77edbf93685cf', 0, 'resourceManifest.resources[0]', '0.1.5.0'),
    ('fbb55df5f1ba56943bfeee04c3793e78d8d5e951fabf6a22345138498e811030', 0, '5c25ba25453f5f73175e0aa1f5812c3ea0e77ec3c5550f1301a77edbf93685cf', 0, 'resources[0]', '0.1.5.0'),
    ('933d78efe1a9428c030cb12545c00670a2db9c7b65ba1733f63ee7751b8edc9c', 0, '5c25ba25453f5f73175e0aa1f5812c3ea0e77ec3c5550f1301a77edbf93685cf', 0, 'resourceManifest.resources[0]', '0.1.5.0'),
    ('261efeb05f05a046eabe425d1df7a534077b536951becd4e473b5a6295455379', 0, '024cc90622fa3646d457736084d8954265dd88dc37c8b0bd9a80f4fd52aa6050', 0, 'resourceManifest.resources[0]', '0.1.3.0'),
    ('261efeb05f05a046eabe425d1df7a534077b536951becd4e473b5a6295455379', 0, '519c3aa18f27b89978915ea6783125d5a6741f81f6cbf62bd4fa7209d60ea244', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('cfdcf5e79db42be618ab2f41da07ee99ea1ea06e2c6b6e60bc76b0581f28b9fc', 0, '024cc90622fa3646d457736084d8954265dd88dc37c8b0bd9a80f4fd52aa6050', 0, 'resources[0]', '0.1.3.0'),
    ('cfdcf5e79db42be618ab2f41da07ee99ea1ea06e2c6b6e60bc76b0581f28b9fc', 0, '519c3aa18f27b89978915ea6783125d5a6741f81f6cbf62bd4fa7209d60ea244', 0, 'resources[1]', '0.1.2.0'),
    ('5f53f82eaf6433fc1f40b43ac96377e723583daa0d2f1400863c278f11b2ddc9', 0, '024cc90622fa3646d457736084d8954265dd88dc37c8b0bd9a80f4fd52aa6050', 0, 'resourceManifest.resources[0]', '0.1.3.0'),
    ('5f53f82eaf6433fc1f40b43ac96377e723583daa0d2f1400863c278f11b2ddc9', 0, '519c3aa18f27b89978915ea6783125d5a6741f81f6cbf62bd4fa7209d60ea244', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('9fe33b413d50a6d85911109cf2991a63f3f307d9de347f69e3a704bd21b4d67e', 0, '5e980dbcd2337b1f516b6479104590e5a9f4df73bca4f7641fdb38941166dc43', 0, 'resourceManifest.resources[0]', '0.1.3.0'),
    ('9fe33b413d50a6d85911109cf2991a63f3f307d9de347f69e3a704bd21b4d67e', 0, 'f1045be8e783fe334434c5a05708c7403361e303226a3bb6c26ee3430be0adb5', 0, 'resourceManifest.resources[1]', '0.1.3.0'),
    ('cbc46e0517b6f0c57fd63d4c9bceac6896be385636ba8c8bd3293159417c59eb', 0, '5e980dbcd2337b1f516b6479104590e5a9f4df73bca4f7641fdb38941166dc43', 0, 'resources[0]', '0.1.3.0'),
    ('cbc46e0517b6f0c57fd63d4c9bceac6896be385636ba8c8bd3293159417c59eb', 0, 'f1045be8e783fe334434c5a05708c7403361e303226a3bb6c26ee3430be0adb5', 0, 'resources[1]', '0.1.3.0'),
    ('6e8ac6f2bf808399319b32791427680d2632e2ca08a70ff3fa33b045fa781380', 0, '5e980dbcd2337b1f516b6479104590e5a9f4df73bca4f7641fdb38941166dc43', 0, 'resourceManifest.resources[0]', '0.1.3.0'),
    ('6e8ac6f2bf808399319b32791427680d2632e2ca08a70ff3fa33b045fa781380', 0, 'f1045be8e783fe334434c5a05708c7403361e303226a3bb6c26ee3430be0adb5', 0, 'resourceManifest.resources[1]', '0.1.3.0'),
    ('ecf6055239b6b2cdb1d91635cb489f65bb1ddf595983bf340829bc23d4fbec36', 0, '0bb639b71a0ef0fa9588cd1d9666666202ab726d8f527dafdca631fc4d40e9ae', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('4911888974996e0b9180b95ace722aeae0ddfacb4d09c6d1c40efc023bb107e8', 0, '0bb639b71a0ef0fa9588cd1d9666666202ab726d8f527dafdca631fc4d40e9ae', 0, 'resources[0]', '0.1.2.0'),
    ('320a2dcaa91a9b21b1ecefc67731098c1db83be13cbda461a0013629230f535d', 0, '0bb639b71a0ef0fa9588cd1d9666666202ab726d8f527dafdca631fc4d40e9ae', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('1126d7e373227b856d1823dccaf43cc856d1e76df2ff5b58c7f5f58aacccc419', 0, '1c57f268b4c84c146087529bdf3cc0f153842ea82cf607b643fb87945beb0bc1', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('9037dff7126c4c78a910e63fd7e7df0f6bc6e257149eed7e4d00705da9581938', 0, '1c57f268b4c84c146087529bdf3cc0f153842ea82cf607b643fb87945beb0bc1', 0, 'resources[0]', '0.1.2.0'),
    ('b158f062183110d55339e00294fd6e7f0f365e0f58fe08cb8d3e6929748a9f55', 0, '1c57f268b4c84c146087529bdf3cc0f153842ea82cf607b643fb87945beb0bc1', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('a351e2da1d014e89a3d45242a656c277974d0bd603ba529b925d64bf77fc4f12', 0, '735c9ea94eefa934cfd8cb42db52e9470fae319f257c96daee3df1802a1eabd7', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('a351e2da1d014e89a3d45242a656c277974d0bd603ba529b925d64bf77fc4f12', 0, 'c15a0af886ecfe99dd1758905b53cd63ce31d5ab782fb53f8c66612173cf3fe2', 0, 'resourceManifest.resources[1]', '0.1.1.0'),
    ('597cefb505ad975ec278550c61edd1bfef7860bf39e9c4c9e24c3b9b7d54f920', 0, '735c9ea94eefa934cfd8cb42db52e9470fae319f257c96daee3df1802a1eabd7', 0, 'resources[0]', '0.1.1.0'),
    ('597cefb505ad975ec278550c61edd1bfef7860bf39e9c4c9e24c3b9b7d54f920', 0, 'c15a0af886ecfe99dd1758905b53cd63ce31d5ab782fb53f8c66612173cf3fe2', 0, 'resources[1]', '0.1.1.0'),
    ('5a62a6372672db0503784c8363b04d232b3dc8bb3ce621ed63bb02a3504ed9f5', 0, '735c9ea94eefa934cfd8cb42db52e9470fae319f257c96daee3df1802a1eabd7', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('5a62a6372672db0503784c8363b04d232b3dc8bb3ce621ed63bb02a3504ed9f5', 0, 'c15a0af886ecfe99dd1758905b53cd63ce31d5ab782fb53f8c66612173cf3fe2', 0, 'resourceManifest.resources[1]', '0.1.1.0'),
    ('635deed378d1bede631925353db2caddbb56c74e6b72b36918e10cd543b0a5e8', 0, '59097c97847b7ea39bbd05f8151779d506c64694a26d0553ce3e38609f11adb6', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('635deed378d1bede631925353db2caddbb56c74e6b72b36918e10cd543b0a5e8', 0, '86e2e3b8106b85c668ccd4be122e20efcc70ae8b7d499f34bb4ef870d1215836', 0, 'resourceManifest.resources[1]', '0.1.1.0'),
    ('a1b65c683529116011ab252855f43a9e4eb8e35f1ba2136c96ac43d84c704b4f', 0, '59097c97847b7ea39bbd05f8151779d506c64694a26d0553ce3e38609f11adb6', 0, 'resources[0]', '0.1.1.0'),
    ('a1b65c683529116011ab252855f43a9e4eb8e35f1ba2136c96ac43d84c704b4f', 0, '86e2e3b8106b85c668ccd4be122e20efcc70ae8b7d499f34bb4ef870d1215836', 0, 'resources[1]', '0.1.1.0'),
    ('13dc40b64e8baa9f4898002acb6e1b5101ffee5eae212cb1ddd51c4b75e1b3cb', 0, '59097c97847b7ea39bbd05f8151779d506c64694a26d0553ce3e38609f11adb6', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('44a221dd5fc468b72a2dbbadf36889b113a24f556ccc2bcc3e4e30b2bd623119', 0, '42344acf4cb85e5649f2f41d6efa40505b3a5232e2c4e9ae9edcd17415b934ff', 0, 'resourceManifest.resources[0]', '1.0.0.0'),
    ('44a221dd5fc468b72a2dbbadf36889b113a24f556ccc2bcc3e4e30b2bd623119', 0, '2517efe637b19867b41240363fc002b650dfda8850c65b573b681172ab434e40', 0, 'resourceManifest.resources[1]', '1.0.0.0'),
    ('cab567ad2ac3c17098afe4557f984a1e8de85c90ea3016e27bc1a53aa0b9e152', 0, '42344acf4cb85e5649f2f41d6efa40505b3a5232e2c4e9ae9edcd17415b934ff', 0, 'resources[0]', '1.0.0.0'),
    ('cab567ad2ac3c17098afe4557f984a1e8de85c90ea3016e27bc1a53aa0b9e152', 0, '2517efe637b19867b41240363fc002b650dfda8850c65b573b681172ab434e40', 0, 'resources[1]', '1.0.0.0'),
    ('6e9541508ade4132dc72d16f1d9b3dbb384d2cfb96b2f8bbacafe2e78b476a3a', 0, '42344acf4cb85e5649f2f41d6efa40505b3a5232e2c4e9ae9edcd17415b934ff', 0, 'resourceManifest.resources[0]', '1.0.0.0'),
    ('6e9541508ade4132dc72d16f1d9b3dbb384d2cfb96b2f8bbacafe2e78b476a3a', 0, '2517efe637b19867b41240363fc002b650dfda8850c65b573b681172ab434e40', 0, 'resourceManifest.resources[1]', '1.0.0.0'),
    ('4485ae2a0a27313579ef1dc8b5368f0c2412ac7674a81c28674276acce67d1ee', 0, '05aa1c124b9406a977bdb3f05c22b7ac95800249777225926e5f2b6731e37b74', 0, 'resourceManifest.resources[0]', '26.0.1.0'),
    ('4485ae2a0a27313579ef1dc8b5368f0c2412ac7674a81c28674276acce67d1ee', 0, '6150d86066e0e2a127a234ddc9d300ce9ac2b0cfa4c9d778fd026ea87cc1574b', 0, 'resourceManifest.resources[1]', '1.0.0.0'),
    ('4485ae2a0a27313579ef1dc8b5368f0c2412ac7674a81c28674276acce67d1ee', 0, '54b8d53c215c7992ab949aa75db1cd92706bdd1fb4a488a1efcdb695141f68c5', 0, 'resourceManifest.resources[2]', '1.0.3.0'),
    ('25a6101a495b7b7fa1a7bfd610b2ea2454b55a4111bb0ec7068768ee3c86f5c9', 0, '05aa1c124b9406a977bdb3f05c22b7ac95800249777225926e5f2b6731e37b74', 0, 'resources[0]', '26.0.1.0'),
    ('25a6101a495b7b7fa1a7bfd610b2ea2454b55a4111bb0ec7068768ee3c86f5c9', 0, '6150d86066e0e2a127a234ddc9d300ce9ac2b0cfa4c9d778fd026ea87cc1574b', 0, 'resources[1]', '1.0.0.0'),
    ('25a6101a495b7b7fa1a7bfd610b2ea2454b55a4111bb0ec7068768ee3c86f5c9', 0, '54b8d53c215c7992ab949aa75db1cd92706bdd1fb4a488a1efcdb695141f68c5', 0, 'resources[2]', '1.0.3.0'),
    ('74af96d8f462eea22e90cbd169f865020a54a9519167c49b6db985a2a0a19dbc', 0, '2e1655e37a1ed730211fd059ba6f4aa2b837893342c30c0186518ddcfe7d2e9c', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('c940ca2a46b939be4025ece622fc883e645550ac6338baa43abd48af9f93f642', 0, 'e3a8cb0895aabcb22b6065bc161224ed0be8c7a77424419294a1c2cee14e2124', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('c940ca2a46b939be4025ece622fc883e645550ac6338baa43abd48af9f93f642', 0, 'cf58c40a1653c1cbcf3d4bb5a89843e76b42de4c798ae36eb3c67bf0b3995d0a', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('ba88ed3c3eb29fe6dcb0646aa5f0390fd9a7b1fbcc865841815ab862c74334b2', 0, 'e3a8cb0895aabcb22b6065bc161224ed0be8c7a77424419294a1c2cee14e2124', 0, 'resources[0]', '0.1.2.0'),
    ('ba88ed3c3eb29fe6dcb0646aa5f0390fd9a7b1fbcc865841815ab862c74334b2', 0, 'cf58c40a1653c1cbcf3d4bb5a89843e76b42de4c798ae36eb3c67bf0b3995d0a', 0, 'resources[1]', '0.1.2.0'),
    ('8d45f8da3f75b52bd3a491e664661c0dc2b30cca5273a9feb78d764d094094fc', 0, 'e3a8cb0895aabcb22b6065bc161224ed0be8c7a77424419294a1c2cee14e2124', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('8d45f8da3f75b52bd3a491e664661c0dc2b30cca5273a9feb78d764d094094fc', 0, 'cf58c40a1653c1cbcf3d4bb5a89843e76b42de4c798ae36eb3c67bf0b3995d0a', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('ef3b852499825863dc37a9afa33273e914ad36bf45667e36f98abf48ae3de40b', 0, 'b565b0ec4c1c83096c954fd227f6f17c34747d858735dbcfd4299ba893a81e1a', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('5c0ed44bc4bbbc8c908017d22a792bc8d6ff9aaabe1229d1d84e915f7e5c8646', 0, 'b565b0ec4c1c83096c954fd227f6f17c34747d858735dbcfd4299ba893a81e1a', 0, 'resources[0]', '0.1.1.0'),
    ('906dca9f691e571ee8cca5f5ebe44176014cf635ac1eb9be78fa4c75d1be2fd2', 0, 'b565b0ec4c1c83096c954fd227f6f17c34747d858735dbcfd4299ba893a81e1a', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('a739d966ba091ea9bf72ebb26d1e7bbeb39cd7e44d0640d94c77700b02c9faef', 0, '87fb717bd5b1092c8a67446d30bb32a6693475b90782eb8e00509d6327773e51', 0, 'resourceManifest.resources[0]', '23.0.1.0'),
    ('f347fcaeeddd791316792d7a293bc591ee11de397fe5853b356b86f3947b4560', 0, '87fb717bd5b1092c8a67446d30bb32a6693475b90782eb8e00509d6327773e51', 0, 'resources[0]', '23.0.1.0'),
    ('4581b27136528e688504f2f84b3f40b9c9d2e1164a095beebb2cf2318f3ecc47', 0, 'b8c7690b3b2b028b3309b5d65ae8d2121cd32c1455cd6da3def06cc70f5e25ec', 0, 'resourceManifest.resources[0]', '23.0.0.50'),
    ('c80cb34f932cb03068146f7eb894a1073b81e1562b8bbb3ac1007de2f369878f', 0, '512c3d6193e8d06cdca3e08645e06916a213b516678fd00d3337238348c98b79', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('c80cb34f932cb03068146f7eb894a1073b81e1562b8bbb3ac1007de2f369878f', 0, '2d522d0bbbf8ad4cc20b976e170590534901c64c4e6f915ab4f6605716136cc8', 0, 'resourceManifest.resources[1]', '0.1.1.0'),
    ('ddc1e06536112748227049a05bfc810a998cf49a412314ed688aa679afe3028a', 0, '512c3d6193e8d06cdca3e08645e06916a213b516678fd00d3337238348c98b79', 0, 'resources[0]', '0.1.1.0'),
    ('d3a98abac5f90dc2e43de458d0502b718e7d6854fc04225a1ccffc8cad730efc', 0, '512c3d6193e8d06cdca3e08645e06916a213b516678fd00d3337238348c98b79', 0, 'resources[0]', '0.1.1.0'),
    ('d3a98abac5f90dc2e43de458d0502b718e7d6854fc04225a1ccffc8cad730efc', 0, '2d522d0bbbf8ad4cc20b976e170590534901c64c4e6f915ab4f6605716136cc8', 0, 'resources[1]', '0.1.1.0'),
    ('e03dd7e46f8a3ea512192d849e654f290769f9648147177a7761083922290058', 0, '512c3d6193e8d06cdca3e08645e06916a213b516678fd00d3337238348c98b79', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('e03dd7e46f8a3ea512192d849e654f290769f9648147177a7761083922290058', 0, '2d522d0bbbf8ad4cc20b976e170590534901c64c4e6f915ab4f6605716136cc8', 0, 'resourceManifest.resources[1]', '0.1.1.0'),
    ('3f754e2fbc8512b3a2d8f816c3fd57175fd099c795096bc502b6d3f091ec79f4', 0, '385fe8f960dacb9031af1c707a27f95871a51c72f29740b3730d10edc54aa1d2', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('42cb046a4d7d8c16eb637d92f3b14eb942b28226a0b59bd45ec3c1e8d62ff0f2', 0, '385fe8f960dacb9031af1c707a27f95871a51c72f29740b3730d10edc54aa1d2', 0, 'resources[0]', '24.0.0.0'),
    ('455b74162f10640493bd8b61030a9ac0b52d924e7a6dfe638fd5e6637db97e1f', 0, '916e0bb09fce0df1b21a99153a89cd68731ac34cdef931c2a6621a1c2de8cb35', 0, 'resourceManifest.resources[0]', '23.0.0.50'),
    ('fd048fd654f49bfeae881aa1a8501805984459b62769ed867ba691db5feba20a', 0, '58173d91f7a841fc5642d9fe3644a8418d72701014d0d1aa2b0e0568a0f25888', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('0d8f0c527b04305f984bc7e7f1919da2646dba979afc734c262ac54ddbd725b0', 0, '58173d91f7a841fc5642d9fe3644a8418d72701014d0d1aa2b0e0568a0f25888', 0, 'resources[0]', '24.0.0.0'),
    ('76729d37cd9c4aff3bcd03845e141d94b1a971d0beb57e766ca60b1a46342cb7', 0, '58173d91f7a841fc5642d9fe3644a8418d72701014d0d1aa2b0e0568a0f25888', 0, 'resources[0]', '24.0.0.0'),
    ('76729d37cd9c4aff3bcd03845e141d94b1a971d0beb57e766ca60b1a46342cb7', 0, '9042cde3679584f641de88213846764e91e4ac7e87a96d7470c75a206d84f394', 0, 'resources[1]', '1.2.0'),
    ('adad5b7cfce848d5cba56ef7501975924728a91f09b4e374e7af74a85d33cd01', 0, '58173d91f7a841fc5642d9fe3644a8418d72701014d0d1aa2b0e0568a0f25888', 0, 'resources[0]', '24.0.0.0'),
    ('adad5b7cfce848d5cba56ef7501975924728a91f09b4e374e7af74a85d33cd01', 0, '9042cde3679584f641de88213846764e91e4ac7e87a96d7470c75a206d84f394', 0, 'resources[1]', '1.2.1'),
    ('77a1ffd194a3490ec23c0d73dd0e921d1d1dd17cd86dacaed1768119ab6a1c40', 0, '58173d91f7a841fc5642d9fe3644a8418d72701014d0d1aa2b0e0568a0f25888', 0, 'resources[0]', '24.0.0.0'),
    ('2132f73fa0bc5f445721ad9ac64002c2c66892b40578084f853a9f8667dad41b', 0, '916e0bb09fce0df1b21a99153a89cd68731ac34cdef931c2a6621a1c2de8cb35', 1, 'resourceManifest.resources[0]', '23.0.0.50'),
    ('9bb2d765ca01004f88b29882e367ee65e1585a14ca37f44f1e99bd0907b622ec', 0, '921edb4fd18160c087fa4cec88d31b2387b855032ca34e9cfdad8825c6363e27', 0, 'resourceManifest.resources[0]', '24.0.3.0'),
    ('9bb2d765ca01004f88b29882e367ee65e1585a14ca37f44f1e99bd0907b622ec', 0, 'fc0586ea8cd4e3b82877cfc7dae1e002233f49b4189eb7e53909732d754f76c9', 0, 'resourceManifest.resources[1]', '24.0.3.0'),
    ('a1faf6564f6131d7ed34a72f166ae319c4d101dbbd9fd2a98e7279aeb05fa80c', 0, '921edb4fd18160c087fa4cec88d31b2387b855032ca34e9cfdad8825c6363e27', 0, 'resources[0]', '24.0.3.0'),
    ('a1faf6564f6131d7ed34a72f166ae319c4d101dbbd9fd2a98e7279aeb05fa80c', 0, 'fc0586ea8cd4e3b82877cfc7dae1e002233f49b4189eb7e53909732d754f76c9', 0, 'resources[1]', '24.0.3.0'),
    ('260b2efdb78be27b21c11ba28746101c934053d098c938b1dfd8f0fe835942ab', 0, '921edb4fd18160c087fa4cec88d31b2387b855032ca34e9cfdad8825c6363e27', 0, 'resourceManifest.resources[0]', '24.0.3.0'),
    ('260b2efdb78be27b21c11ba28746101c934053d098c938b1dfd8f0fe835942ab', 0, 'fc0586ea8cd4e3b82877cfc7dae1e002233f49b4189eb7e53909732d754f76c9', 0, 'resourceManifest.resources[1]', '24.0.3.0'),
    ('e6b2f372ea5270bac4e39c66c7721a3e98fb015ba8a9b759569ddf14b480fa46', 0, '6371e66967926c5f9a4701893d3001f98975a43287d09f24659c68f6f97f51a0', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('e6b2f372ea5270bac4e39c66c7721a3e98fb015ba8a9b759569ddf14b480fa46', 0, '119fc611a6482ec14887ded911ff12003054569908bf2a8fc252492b2b6985ac', 0, 'resourceManifest.resources[1]', '24.0.0.0'),
    ('7914287ae098de67d154afba3425b182215787c84b00f727027b30ce2ee46b55', 0, 'bf5fd9cb10d801c4a33d7198aeac04fa7c12a1398912cbdb4a87594627793d0c', 0, 'resources[0]', '24.0.0.1'),
    ('7914287ae098de67d154afba3425b182215787c84b00f727027b30ce2ee46b55', 0, 'f3bde53fbc0b9d64db1cdb3b842cf53cd01aa66f6fcd314da4bbca50bc168f7e', 0, 'resources[1]', '24.0.0.1'),
    ('555ce8549271b42925ca8c3ec80b3aaabe42a612d48bb766e7fdeceb68a3547e', 0, '6371e66967926c5f9a4701893d3001f98975a43287d09f24659c68f6f97f51a0', 0, 'resources[0]', '24.0.0.0'),
    ('555ce8549271b42925ca8c3ec80b3aaabe42a612d48bb766e7fdeceb68a3547e', 0, '119fc611a6482ec14887ded911ff12003054569908bf2a8fc252492b2b6985ac', 0, 'resources[1]', '24.0.0.0'),
    ('41b7f38977cdab5ffc19263e41a22fac609b795131df7a7a7e364634cb627ef2', 0, '6371e66967926c5f9a4701893d3001f98975a43287d09f24659c68f6f97f51a0', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('41b7f38977cdab5ffc19263e41a22fac609b795131df7a7a7e364634cb627ef2', 0, '119fc611a6482ec14887ded911ff12003054569908bf2a8fc252492b2b6985ac', 0, 'resourceManifest.resources[1]', '24.0.0.0'),
    ('62e46eb4b322e5c152ea4d42ce73f8a1ef8180444915a47046f33bc2475eac6a', 0, '68ff62dc1e4a613c969a71ec3029cb4e3a8e3e3df6f727597868419cdb50387e', 0, 'resourceManifest.resources[0]', '1.0.0.0'),
    ('b8f2837874787123276cace4f851feaa48900718f3e55097fd1f9d4969c0dac6', 0, '68ff62dc1e4a613c969a71ec3029cb4e3a8e3e3df6f727597868419cdb50387e', 0, 'resources[0]', '1.0.0.0'),
    ('722e9cdcfa7b69c0ca63d718779b49b18eb84f28599f8b3886c2b3868bb1e11e', 0, '2e1655e37a1ed730211fd059ba6f4aa2b837893342c30c0186518ddcfe7d2e9c', 1, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('8d9925879a562aed6be972c958bb07752958366b36862124d2c2a8ac795e740e', 0, '1eea7a43e83f7820ac75061f7f83b7b766d92fedc7e4d39759d8241df2ddd913', 0, 'resourceManifest.resources[0]', '1.0.0.0'),
    ('8d9925879a562aed6be972c958bb07752958366b36862124d2c2a8ac795e740e', 0, '03b83ccf7077584d0a39d6f8bbcecd5ad6ffda1c8e7f5c501b969d28877a7431', 0, 'resourceManifest.resources[1]', '1.0.0.0'),
    ('5d402bb6a1c06949e82c46e9f302149c680803cd71c063c819cae372f41aa85a', 0, 'f92037059a014e521f930d2190e3718a81db5a9121531977087af052020822cc', 0, 'resources[0]', '1.0.0.0'),
    ('5d402bb6a1c06949e82c46e9f302149c680803cd71c063c819cae372f41aa85a', 0, '7c05a6a2d53de299740b59d822eed76e7854e5644ae0dc185483e583fd3d7b22', 0, 'resources[1]', '1.0.0.0'),
    ('5d402bb6a1c06949e82c46e9f302149c680803cd71c063c819cae372f41aa85a', 1, 'f92037059a014e521f930d2190e3718a81db5a9121531977087af052020822cc', 0, 'resources[0]', '1.0.0.0'),
    ('5d402bb6a1c06949e82c46e9f302149c680803cd71c063c819cae372f41aa85a', 1, '7c05a6a2d53de299740b59d822eed76e7854e5644ae0dc185483e583fd3d7b22', 0, 'resources[1]', '1.0.0.0'),
    ('89bfb4b31c4f0fab52caee1507bdc4c5857dca6930e53cae5b435d0ab76fd396', 0, '7c05a6a2d53de299740b59d822eed76e7854e5644ae0dc185483e583fd3d7b22', 0, 'resources[0]', '1.0.0.0'),
    ('89bfb4b31c4f0fab52caee1507bdc4c5857dca6930e53cae5b435d0ab76fd396', 0, 'f92037059a014e521f930d2190e3718a81db5a9121531977087af052020822cc', 0, 'resources[1]', '1.0.0.0'),
    ('f5a503dc3ffc2ea281f3687db6b3b6f15c63c31cf02f83f46f809ba7a5c4217e', 0, '1eea7a43e83f7820ac75061f7f83b7b766d92fedc7e4d39759d8241df2ddd913', 0, 'resources[0]', '1.0.0.0'),
    ('f5a503dc3ffc2ea281f3687db6b3b6f15c63c31cf02f83f46f809ba7a5c4217e', 0, '03b83ccf7077584d0a39d6f8bbcecd5ad6ffda1c8e7f5c501b969d28877a7431', 0, 'resources[1]', '1.0.0.0'),
    ('59b925a616d4bc01141d421d86a80f31bc77555431f7b578266e7c72b6f6093f', 0, '916e0bb09fce0df1b21a99153a89cd68731ac34cdef931c2a6621a1c2de8cb35', 2, 'resourceManifest.resources[0]', '23.0.0.50'),
    ('5e5ecb42ad690aa0262f71aad58898853b93f5da54a974834d2fbbb557d022a4', 0, 'd6c074a5f66ea70d11e917ff1fd75f3c0a83eb9894c5d3bfacd26c09d4fb7418', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('5e5ecb42ad690aa0262f71aad58898853b93f5da54a974834d2fbbb557d022a4', 0, '41ebd9d9eef48d27fa5460692422282c30b5656851e162a29affa82bae8b77a4', 0, 'resourceManifest.resources[1]', '24.0.0.0'),
    ('1b4450bee912225e1deaa56cda280e7e11aaae1473a9e2685e29328efb1a3ff7', 0, 'd6c074a5f66ea70d11e917ff1fd75f3c0a83eb9894c5d3bfacd26c09d4fb7418', 0, 'resources[0]', '24.0.0.0'),
    ('1b4450bee912225e1deaa56cda280e7e11aaae1473a9e2685e29328efb1a3ff7', 0, '41ebd9d9eef48d27fa5460692422282c30b5656851e162a29affa82bae8b77a4', 0, 'resources[1]', '24.0.0.0'),
    ('ffb72dcaede5f8edab77305b28024aed0292caedc9207c2d42e5238fd8eb7b0a', 0, '6371e66967926c5f9a4701893d3001f98975a43287d09f24659c68f6f97f51a0', 1, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('ffb72dcaede5f8edab77305b28024aed0292caedc9207c2d42e5238fd8eb7b0a', 0, '119fc611a6482ec14887ded911ff12003054569908bf2a8fc252492b2b6985ac', 1, 'resourceManifest.resources[1]', '24.0.0.0'),
    ('b6dcaacb30b8b450105a61d6411cb220af293ceac5ae1080ac7727f58406b8f8', 0, 'd430985c76b059a2e9ce8fd8dfa64cda5da31f8c9702bf923c45a20e51831bd2', 0, 'resourceManifest.resources[0]', '1.0.0.0'),
    ('b6dcaacb30b8b450105a61d6411cb220af293ceac5ae1080ac7727f58406b8f8', 0, '7c30682de9140c4a45ea1a9470d87be87996ce5b4acd311a477b013ae32bcbcb', 0, 'resourceManifest.resources[1]', '1.0.0.0'),
    ('7ffa94447e709a0b40520409cc5d8332639d32f70d1ab75a2b85c8b415393c02', 0, '3be81ee255a6efbe58c7e748170b99f94519c3d142f762bda5f69f793bc329ce', 0, 'resources[0]', '1.0.0.0'),
    ('7ffa94447e709a0b40520409cc5d8332639d32f70d1ab75a2b85c8b415393c02', 0, '9012c0180518990d5eb6cc7ad98638dfc5620fde42b6d2c60743b2a61f597f8f', 0, 'resources[1]', '1.0.0.0'),
    ('a05696f5ac28307838db247aa7658d6bed022f3821a208b228b6f4141d818367', 0, 'd430985c76b059a2e9ce8fd8dfa64cda5da31f8c9702bf923c45a20e51831bd2', 0, 'resources[0]', '1.0.0.0'),
    ('a05696f5ac28307838db247aa7658d6bed022f3821a208b228b6f4141d818367', 0, '7c30682de9140c4a45ea1a9470d87be87996ce5b4acd311a477b013ae32bcbcb', 0, 'resources[1]', '1.0.0.0'),
    ('f9b234a805cadf44ae4e767e62793b186e6b5d8c1fdd7a8b4fb6aedffe422089', 0, '42344acf4cb85e5649f2f41d6efa40505b3a5232e2c4e9ae9edcd17415b934ff', 0, 'resourceManifest.resources[0]', '1.0.0.0'),
    ('f9b234a805cadf44ae4e767e62793b186e6b5d8c1fdd7a8b4fb6aedffe422089', 0, '2517efe637b19867b41240363fc002b650dfda8850c65b573b681172ab434e40', 0, 'resourceManifest.resources[1]', '1.0.0.0'),
    ('6ff81f538218613533974e83d85ff77000bd9a8693d24ee23edf6c754dee924b', 0, 'd67de7bc3cc6467dfd0eef727b2b2f56f3eb8e2a7d072a17f4cd6e97247dcceb', 0, 'resourceManifest.resources[0]', '25.0.0.51'),
    ('10bd5374fa0f65e498189c54cf94fb3148d50c692ec85e5c61324622be214c13', 0, '58173d91f7a841fc5642d9fe3644a8418d72701014d0d1aa2b0e0568a0f25888', 0, 'resources[0]', '24.0.0.0'),
    ('868bf1034a4efaa0d38e88df250660157d04965a1d5df48794f0067728950d87', 0, 'c686242e1fe7aa85c0a9b178ad39c21b02e4ed3a6a7c44071f02cf342c77b6d4', 0, 'resources[0]', '25.0.0.50'),
    ('f51b6c69661f2ead5d2040bc2a210a899a31dcf741bd9091d99d3dde48473519', 0, '6322af67041618168290d9281d59a85cad79fd9261631bd70187f4d2246568ca', 0, 'resources[0]', '25.0.0.50'),
    ('8de5c68f8852b2c13e1a96bd0bdd776f2807426dbe53665f8ee854aa54ca391e', 0, 'a4dd2ebca6de21d2bf7b403b0eddfb318f7a1ccc606dc55b3faa1113be7b7eb9', 0, 'resources[0]', '25.0.0.0'),
    ('3277726d79d4f7ba70010079f42615925a79a86ed9b6356ed4669e134633d5e9', 0, 'e879286d78ed7b38928ee0fac4358434e6e895457b895e5a9d41a2a5f335219e', 0, 'resources[0]', '25.0.0.51'),
    ('f52e100d9abedbd09c461a5beb4b6646f24063da031736fe706750b7bbe56683', 0, 'd67de7bc3cc6467dfd0eef727b2b2f56f3eb8e2a7d072a17f4cd6e97247dcceb', 0, 'resources[0]', '25.0.0.51'),
    ('3a8e38bbb7ad5b9bd2325d813e507624574ea4f3e868584772fbdb698aa5ed29', 0, '94fe382e03206b7a350d8f578d904e9110a0c90d2228a9ed837ff01e5e4d22ad', 0, 'resourceManifest.resources[0]', '26.0.0.50'),
    ('3a8e38bbb7ad5b9bd2325d813e507624574ea4f3e868584772fbdb698aa5ed29', 0, '5dd668851a15de8945b6170ded2910175d3295a76c6397d06fda34b0325f44f0', 0, 'resourceManifest.resources[1]', '26.0.0.50'),
    ('d30d61a4ba809e6bac2af666edfac181a675109422771425904a999287e394e8', 0, '523a959d1a4c793713bd3b396f2eee6bed66fa355b70a2637bccb2f643e2a008', 0, 'resources[0]', '26.0.0.50'),
    ('d30d61a4ba809e6bac2af666edfac181a675109422771425904a999287e394e8', 0, '5022a8ef140ab956d3e73e1844f9bdcd04c68522e8d749d53067d5dce8166c4f', 0, 'resources[1]', '26.0.0.50'),
    ('daa3bdb306b4790d56d6328de87dc73bb773b50d5b174efb5dd82fe9c16d21fb', 0, 'd836af7d36ed26e768e94b059cdd86dfbb2128ace89ac539953d14381aae3e3d', 0, 'resources[0]', '26.0.0.50'),
    ('daa3bdb306b4790d56d6328de87dc73bb773b50d5b174efb5dd82fe9c16d21fb', 0, 'a98a7ee3c2c8adfe8cd44d2f2d8cf59c2e8c9f43c70a6b716f769598548419bd', 0, 'resources[1]', '26.0.0.50'),
    ('c4bb35ad4531288769b7f319d151ea419a3463a383024797e80a382de6078c43', 0, '0173ba661e8bc5139ca88a31b899388331d5c45d402cfb368dbf16160cb8f3c7', 0, 'resources[0]', '26.0.0.50'),
    ('c4bb35ad4531288769b7f319d151ea419a3463a383024797e80a382de6078c43', 0, '3344d988265ab9b1e972d0b1e008bcaa2bd2429203cf3509551c0938ebdaa4ad', 0, 'resources[1]', '26.0.0.50'),
    ('9b04c9f56445f79c142745541ff5868640535ab39d998836219bf990be35c8a2', 0, '94fe382e03206b7a350d8f578d904e9110a0c90d2228a9ed837ff01e5e4d22ad', 0, 'resources[0]', '26.0.0.50'),
    ('9b04c9f56445f79c142745541ff5868640535ab39d998836219bf990be35c8a2', 0, '5dd668851a15de8945b6170ded2910175d3295a76c6397d06fda34b0325f44f0', 0, 'resources[1]', '26.0.0.50'),
    ('da526f6f466f4bc086398b86af3fca1a839b4146e3853157fd968ae32d42c390', 0, '65bba9707312bf6d401eadd2b976266349dc9d80a91fdbbd9b187f830efe0d79', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('da526f6f466f4bc086398b86af3fca1a839b4146e3853157fd968ae32d42c390', 0, '4b0f25a00c732b0519a8a9b889960c289b8ef9b33c92d98dbc497c5558ea0acc', 0, 'resourceManifest.resources[1]', '0.1.1.0'),
    ('d80fe75d07960a07aa55365fee9875daa05ac0b3d80abae230d0993890762a00', 0, '32f30ab5f0c55837280de2790d6e4b8949b2c575db1e09ded176e792040a9e16', 0, 'resources[0]', '0.1.1.0'),
    ('d80fe75d07960a07aa55365fee9875daa05ac0b3d80abae230d0993890762a00', 0, '04404da08075975d147e72f8e5c63d4eed7f9e40975842ef3d7aeb6204609746', 0, 'resources[1]', '0.1.1.0'),
    ('5d0e071e0a257b1e1067e5a4fb52f8a9d98b5c9d41a1e1bbb3b10b1ff2756f10', 0, '65bba9707312bf6d401eadd2b976266349dc9d80a91fdbbd9b187f830efe0d79', 0, 'resources[0]', '0.1.1.0'),
    ('5d0e071e0a257b1e1067e5a4fb52f8a9d98b5c9d41a1e1bbb3b10b1ff2756f10', 0, '4b0f25a00c732b0519a8a9b889960c289b8ef9b33c92d98dbc497c5558ea0acc', 0, 'resources[1]', '0.1.1.0'),
    ('1a0ba7f34dc956f6cf2686c7a4e9b42c8d654dee02fff15a1cae822ef5b915c0', 0, '76ac856f705a1626b6be4212eae50b874fdde09b660bd9e0f3a72ea4db0631c1', 0, 'resourceManifest.resources[0]', '26.0.1.50'),
    ('1a0ba7f34dc956f6cf2686c7a4e9b42c8d654dee02fff15a1cae822ef5b915c0', 0, 'd36b93ed08a75feb57a2a5ad6708e400652921ec8e1f48ce0985bb484f55f11e', 0, 'resourceManifest.resources[1]', '26.0.1.50'),
    ('b2adc161196b8777a330efa8f140e578897a289182414a5250391ac0c52a0d05', 0, '76ac856f705a1626b6be4212eae50b874fdde09b660bd9e0f3a72ea4db0631c1', 0, 'resources[0]', '26.0.1.50'),
    ('b2adc161196b8777a330efa8f140e578897a289182414a5250391ac0c52a0d05', 0, 'd36b93ed08a75feb57a2a5ad6708e400652921ec8e1f48ce0985bb484f55f11e', 0, 'resources[1]', '26.0.1.50'),
    ('57f8d5807bf4105bc3f17d90bd09633a78df8f03151e270b45bc39e1c32d4b95', 0, '2e5f8786b728bd422b18c81ecba993e9f4b17b965ecc05ed57ea0701ad44561e', 0, 'resourceManifest.resources[0]', '0.1.3.0'),
    ('2f93a796d69a98cefe4b98dafcbf55fd313cd1f866e881fb0c0c0ebcf52a0c17', 0, '2e5f8786b728bd422b18c81ecba993e9f4b17b965ecc05ed57ea0701ad44561e', 0, 'resources[0]', '0.1.3.0'),
    ('8417e62b7e3e596da6aa5584446e0a219faba4f33320299cddc357fdd7b53bce', 0, 'fa967503b2c2f16e59ddf37350959f65da3152c084179fc4bf25dcd20ef400b1', 0, 'resourceManifest.resources[0]', '2026.9.22.1'),
    ('8417e62b7e3e596da6aa5584446e0a219faba4f33320299cddc357fdd7b53bce', 0, '16c50b00fee61e25175df294d3507787ac65a1e942646c742e6aa3c600b68a94', 0, 'resourceManifest.resources[1]', '2026.9.22.1'),
    ('aaa37a9cb50325a93405d16021243ba88764b6caa271a5fc945bbb4414fde909', 0, 'fa967503b2c2f16e59ddf37350959f65da3152c084179fc4bf25dcd20ef400b1', 0, 'resources[0]', '2026.9.22.1'),
    ('aaa37a9cb50325a93405d16021243ba88764b6caa271a5fc945bbb4414fde909', 0, '16c50b00fee61e25175df294d3507787ac65a1e942646c742e6aa3c600b68a94', 0, 'resources[1]', '2026.9.22.1'),
    ('2876e8a125d62c3421d0debb53354ec5cec8929196d2964d45b422cd76bd18cb', 0, '385fe8f960dacb9031af1c707a27f95871a51c72f29740b3730d10edc54aa1d2', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('1bdbd76f4dcb3bbadd442c6f5c65793683e3f3f6daad89d284bf44914427d3ce', 0, '5ac0b2f026465d64dbce64f0efeb7368c61fb7724617843433ff703e2b2aba7a', 0, 'resourceManifest.resources[0]', '26.0.1.0'),
    ('1bdbd76f4dcb3bbadd442c6f5c65793683e3f3f6daad89d284bf44914427d3ce', 0, 'af9ac84633799e12c86ad50e4041cd4643a070a8dd9331f93913ba4d382773dd', 0, 'resourceManifest.resources[1]', '26.0.1.0'),
    ('14a64f8ea0b4db521554417de50b62ce7842569ce99bc69597d6d24a3070408f', 0, 'a021cfbf8b57e68ead7e00bdb179e3c3996ea44cfc074f4afb043731b5b38b36', 0, 'resources[0]', '26.0.0.50'),
    ('14a64f8ea0b4db521554417de50b62ce7842569ce99bc69597d6d24a3070408f', 0, '058b48147ef0cdb562fb5e33807ba9e31d5ad5035df6acf08167655af2c7c349', 0, 'resources[1]', '26.0.0.50'),
    ('aa1206f96e8025fa80ab8f4162d14a30336cc0107b8a3ba0bba6f5ae7e185413', 0, '48cabfae74c0303f29b66d1a6e11b67de026097270e585658be9c710f341f486', 0, 'resources[0]', '26.0.1.50'),
    ('aa1206f96e8025fa80ab8f4162d14a30336cc0107b8a3ba0bba6f5ae7e185413', 0, '5bb0c5815585058f71239bcf18c5aaff4aa0f67aa483592dda70d45180628a22', 0, 'resources[1]', '26.0.1.50'),
    ('ab09136f337e1946ad6c45c4bc7844719ad602a1e190992f9c4e58e31da7ad9b', 0, '5ac0b2f026465d64dbce64f0efeb7368c61fb7724617843433ff703e2b2aba7a', 0, 'resources[0]', '26.0.1.0'),
    ('ab09136f337e1946ad6c45c4bc7844719ad602a1e190992f9c4e58e31da7ad9b', 0, 'af9ac84633799e12c86ad50e4041cd4643a070a8dd9331f93913ba4d382773dd', 0, 'resources[1]', '26.0.1.0'),
    ('ed20281842fcbaac628097ee4717341c7a6d3216b2c506a1a100eb39c682725c', 0, '0ad559a5ce8767644c96b224730afc1299a92b69a9fedca401b472ffdc680ea8', 0, 'resourceManifest.resources[0]', '26.0.1.50'),
    ('ed20281842fcbaac628097ee4717341c7a6d3216b2c506a1a100eb39c682725c', 0, '28c1f8f0a7460ad7645fb10e29c5e34045d1131ebf2481b0a8fd60e50e08ae54', 0, 'resourceManifest.resources[1]', '26.0.1.50'),
    ('fcbea17cfc9612964884d828f43d2b678c168281aa96a50749542b4cf422692c', 0, '6b5974786ef212f0fc98c8c6805ffed776c48cacb8e6ab6fed897ebae69e3782', 0, 'resources[0]', '24.0.0.0'),
    ('fcbea17cfc9612964884d828f43d2b678c168281aa96a50749542b4cf422692c', 0, '9b56db833330e2d8974d5b99e8b3e856fef6347b73a5f6a3624a123836bfb058', 0, 'resources[1]', '24.0.0.0'),
    ('81e3415a0b56174630e5be406ac4e914cf61f7c78bd12ecc5804bdf378a41c8a', 0, '294f56cdadb1787babeb50d3e00351424694dab94e19ec23d9562ed8face5a58', 0, 'resources[0]', '26.0.1.50'),
    ('81e3415a0b56174630e5be406ac4e914cf61f7c78bd12ecc5804bdf378a41c8a', 0, '38e51d9604b5eabb7a730e0a26e2d505110d9abc66787733f835f07b7f15c4ff', 0, 'resources[1]', '26.0.1.50'),
    ('524aec115dec585f771dfe8a78a43e6530aff37e0d95c64e42841ad6451295ae', 0, '0ad559a5ce8767644c96b224730afc1299a92b69a9fedca401b472ffdc680ea8', 0, 'resources[0]', '26.0.1.50'),
    ('524aec115dec585f771dfe8a78a43e6530aff37e0d95c64e42841ad6451295ae', 0, '28c1f8f0a7460ad7645fb10e29c5e34045d1131ebf2481b0a8fd60e50e08ae54', 0, 'resources[1]', '26.0.1.50'),
    ('9a42fdc84d8425b2f217d44aa79b09d8a620048579662bb4ea5a47be00f25f41', 0, 'c86c8c0ebedc360bf7fee864bb379e3bae998e7bbe0c92467df255cad9119935', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('9a42fdc84d8425b2f217d44aa79b09d8a620048579662bb4ea5a47be00f25f41', 0, '890c39d007168305f13cdea32c2f4dca9a08f904b5337a3b1b00ea04582917f4', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('7f35a49d73e3567cebd940a99b9bb7f19c8057ec7a3c8caf00a4fbb7c8e7de2b', 0, 'c86c8c0ebedc360bf7fee864bb379e3bae998e7bbe0c92467df255cad9119935', 0, 'resources[0]', '0.1.2.0'),
    ('7f35a49d73e3567cebd940a99b9bb7f19c8057ec7a3c8caf00a4fbb7c8e7de2b', 0, '890c39d007168305f13cdea32c2f4dca9a08f904b5337a3b1b00ea04582917f4', 0, 'resources[1]', '0.1.2.0'),
    ('d82ec9706652ddb9e43eb602b898218583b669e11c34f685b1e3ec5e8453d07c', 0, 'c86c8c0ebedc360bf7fee864bb379e3bae998e7bbe0c92467df255cad9119935', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('d82ec9706652ddb9e43eb602b898218583b669e11c34f685b1e3ec5e8453d07c', 0, '890c39d007168305f13cdea32c2f4dca9a08f904b5337a3b1b00ea04582917f4', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('98324f30a3842a8ccd45efb5af75a2b66c5738048e299811abeba09b197efd6d', 0, '388397c1cedb998de7b3f44b145196d956bc032c6f4cb733937c0641112a3148', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('98324f30a3842a8ccd45efb5af75a2b66c5738048e299811abeba09b197efd6d', 0, 'df924f77a611a8c874568113c061958233fb58964b8355d64b05d24f53dcb846', 0, 'resourceManifest.resources[1]', '0.1.1.0'),
    ('98324f30a3842a8ccd45efb5af75a2b66c5738048e299811abeba09b197efd6d', 0, '442bcf297f7aa07515f94d8abeb816603ee38c6fd6d4af444372b6d7f2b68ff4', 0, 'resourceManifest.resources[2]', '26.0.1.0'),
    ('716adc4e8506b2b37290cc4bca794d212f466c9d1a7d69cdfc010796d4ab6d3b', 0, '442bcf297f7aa07515f94d8abeb816603ee38c6fd6d4af444372b6d7f2b68ff4', 0, 'resources[0]', '26.0.1.0'),
    ('1f967cd54361e7d5a5824682697466aef6a385b24d443fd3a4f6f491418d48d5', 0, '388397c1cedb998de7b3f44b145196d956bc032c6f4cb733937c0641112a3148', 0, 'resources[0]', '0.1.1.0'),
    ('1f967cd54361e7d5a5824682697466aef6a385b24d443fd3a4f6f491418d48d5', 0, 'df924f77a611a8c874568113c061958233fb58964b8355d64b05d24f53dcb846', 0, 'resources[1]', '0.1.1.0'),
    ('1f967cd54361e7d5a5824682697466aef6a385b24d443fd3a4f6f491418d48d5', 0, '442bcf297f7aa07515f94d8abeb816603ee38c6fd6d4af444372b6d7f2b68ff4', 0, 'resources[2]', '26.0.1.0'),
    ('48b0be4b6f2c70c6f73d4abfd1b73c0b0638cb5c8369ca1cb143c0fdab08065c', 0, '388397c1cedb998de7b3f44b145196d956bc032c6f4cb733937c0641112a3148', 0, 'resourceManifest.resources[0]', '0.1.1.0'),
    ('48b0be4b6f2c70c6f73d4abfd1b73c0b0638cb5c8369ca1cb143c0fdab08065c', 0, '06bd78f6376c2b6aba452185663cf48a4fb594a987788174bb749410be22c213', 0, 'resourceManifest.resources[1]', '0.1.3.0'),
    ('48b0be4b6f2c70c6f73d4abfd1b73c0b0638cb5c8369ca1cb143c0fdab08065c', 0, 'df924f77a611a8c874568113c061958233fb58964b8355d64b05d24f53dcb846', 0, 'resourceManifest.resources[2]', '0.1.1.0'),
    ('57073c1807e65a5cfd291914a9803126fe6d22be7e28cae0d7dfd3f0aab5e0e7', 0, '781a9a046e82afdd199cf3ab75baf925576ead16c523e139972729637dd14f90', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('57073c1807e65a5cfd291914a9803126fe6d22be7e28cae0d7dfd3f0aab5e0e7', 0, '54796dbcf01cdc9144b5b1f5a640f528ed70a984ab6eb67220970f9069db08f1', 0, 'resourceManifest.resources[1]', '0.1.5.0'),
    ('57073c1807e65a5cfd291914a9803126fe6d22be7e28cae0d7dfd3f0aab5e0e7', 0, '31b3f57d8a5104bf0426f37087cbede5a3989a4d469115f76b99b449f44eb253', 0, 'resourceManifest.resources[2]', '0.1.2.0'),
    ('a87133dfdea76b7129d96cad195d0e6bdbb1d3f8c4183c275a953db874874b20', 0, '781a9a046e82afdd199cf3ab75baf925576ead16c523e139972729637dd14f90', 0, 'resources[0]', '0.1.2.0'),
    ('a87133dfdea76b7129d96cad195d0e6bdbb1d3f8c4183c275a953db874874b20', 0, '54796dbcf01cdc9144b5b1f5a640f528ed70a984ab6eb67220970f9069db08f1', 0, 'resources[1]', '0.1.5.0'),
    ('a87133dfdea76b7129d96cad195d0e6bdbb1d3f8c4183c275a953db874874b20', 0, '31b3f57d8a5104bf0426f37087cbede5a3989a4d469115f76b99b449f44eb253', 0, 'resources[2]', '0.1.2.0'),
    ('d6dfe420d69b79402d72d204d9742cb2d16740194d03f6172aea8045840ceaf2', 0, '781a9a046e82afdd199cf3ab75baf925576ead16c523e139972729637dd14f90', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('d6dfe420d69b79402d72d204d9742cb2d16740194d03f6172aea8045840ceaf2', 0, '54796dbcf01cdc9144b5b1f5a640f528ed70a984ab6eb67220970f9069db08f1', 0, 'resourceManifest.resources[1]', '0.1.5.0'),
    ('d6dfe420d69b79402d72d204d9742cb2d16740194d03f6172aea8045840ceaf2', 0, '31b3f57d8a5104bf0426f37087cbede5a3989a4d469115f76b99b449f44eb253', 0, 'resourceManifest.resources[2]', '0.1.2.0'),
    ('e476a44c99cea79db319a09fb4c976d88e6939b90e7cbe7e5eb5c5b480955df4', 0, 'ef8da9c43335fa72632708468990cb8f0750bde85bd4301007b8dbbae90e946f', 0, 'resourceManifest.resources[0]', '25.0.1.0'),
    ('fce16028b367b854eb2723b166bd186d2669233834066b96b7e2f390f42575f4', 0, '44cf66a6fffffde1072f101f07fafc4d1490bf0efb7f8a0beffcc58cf4076e21', 0, 'resources[0]', '0.1.5.0'),
    ('0048cedffcf055fc674f6a3d10ab884f62c4ff57c40b61efda1baa2941102243', 0, 'ef8da9c43335fa72632708468990cb8f0750bde85bd4301007b8dbbae90e946f', 0, 'resources[0]', '25.0.1.0'),
    ('0f199a4b60c755a382195964f19bf50670cd47180a3fc24e7dfd0808c3436f6d', 0, '44cf66a6fffffde1072f101f07fafc4d1490bf0efb7f8a0beffcc58cf4076e21', 0, 'resourceManifest.resources[0]', '0.1.5.0'),
    ('79b314ba9b97ab84be12decfde36797586dd09b5e61464aea53d10e154e52335', 0, '44cf66a6fffffde1072f101f07fafc4d1490bf0efb7f8a0beffcc58cf4076e21', 0, 'resources[0]', '0.1.5.0'),
    ('754a2a8cf8f19f8fd2128e622d74de35f839cd6825b15c27584b83877228003e', 0, 'f547b7f2b38a2419cc1a1feb80b34160a290eeb38b40d7465d5343f48a209844', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('754a2a8cf8f19f8fd2128e622d74de35f839cd6825b15c27584b83877228003e', 0, 'c57177c2c70c0e45ee8c13017c631c1f4d9f1ead84a9f644b911bb4b59093364', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('754a2a8cf8f19f8fd2128e622d74de35f839cd6825b15c27584b83877228003e', 0, '25eb2ee25b156606b1a70f38bbf091118a09b1327a416afa7b3090d1222f273b', 0, 'resourceManifest.resources[2]', '0.1.2.0'),
    ('a1308842043783d3a53ca4d608ff2db69f1eea1df6bc7be0464d682d27ad5969', 0, 'f547b7f2b38a2419cc1a1feb80b34160a290eeb38b40d7465d5343f48a209844', 0, 'resources[0]', '0.1.2.0'),
    ('a1308842043783d3a53ca4d608ff2db69f1eea1df6bc7be0464d682d27ad5969', 0, 'c57177c2c70c0e45ee8c13017c631c1f4d9f1ead84a9f644b911bb4b59093364', 0, 'resources[1]', '0.1.2.0'),
    ('a1308842043783d3a53ca4d608ff2db69f1eea1df6bc7be0464d682d27ad5969', 0, '25eb2ee25b156606b1a70f38bbf091118a09b1327a416afa7b3090d1222f273b', 0, 'resources[2]', '0.1.2.0'),
    ('c2aba27824967e3e6ec94b7b989c8338ab09276383d1abf796625d276d9f9712', 0, 'f547b7f2b38a2419cc1a1feb80b34160a290eeb38b40d7465d5343f48a209844', 0, 'resourceManifest.resources[0]', '0.1.2.0'),
    ('c2aba27824967e3e6ec94b7b989c8338ab09276383d1abf796625d276d9f9712', 0, 'c57177c2c70c0e45ee8c13017c631c1f4d9f1ead84a9f644b911bb4b59093364', 0, 'resourceManifest.resources[1]', '0.1.2.0'),
    ('c2aba27824967e3e6ec94b7b989c8338ab09276383d1abf796625d276d9f9712', 0, '25eb2ee25b156606b1a70f38bbf091118a09b1327a416afa7b3090d1222f273b', 0, 'resourceManifest.resources[2]', '0.1.2.0'),
    ('01d773c7a6db3957743c53d5b28e8b401b7749ef6a3cbe03bf8e22783cf75e18', 0, '6e497939ee155b90561b1377f5d81939a4c8163281d5f401fb739d7f9104ed30', 0, 'resourceManifest.resources[0]', '0.1.3.0'),
    ('01d773c7a6db3957743c53d5b28e8b401b7749ef6a3cbe03bf8e22783cf75e18', 0, 'b601a1b2678fc09c84d445d0593b2d51c279f420f7c22ae04eb8ec28f320c842', 0, 'resourceManifest.resources[1]', '0.1.3.0'),
    ('01d773c7a6db3957743c53d5b28e8b401b7749ef6a3cbe03bf8e22783cf75e18', 0, 'eecb25b7e97df8a2ea886de8b1b54fd8b22b1616f3b7009e3d79512ff29a6bbe', 0, 'resourceManifest.resources[2]', '0.1.5.0'),
    ('dff724c1c1970b481bf7abe5e6e56ccdfd4303f37d3dbfa44aec805b96d67309', 0, '6e497939ee155b90561b1377f5d81939a4c8163281d5f401fb739d7f9104ed30', 0, 'resources[0]', '0.1.3.0'),
    ('dff724c1c1970b481bf7abe5e6e56ccdfd4303f37d3dbfa44aec805b96d67309', 0, 'b601a1b2678fc09c84d445d0593b2d51c279f420f7c22ae04eb8ec28f320c842', 0, 'resources[1]', '0.1.3.0'),
    ('dff724c1c1970b481bf7abe5e6e56ccdfd4303f37d3dbfa44aec805b96d67309', 0, 'eecb25b7e97df8a2ea886de8b1b54fd8b22b1616f3b7009e3d79512ff29a6bbe', 0, 'resources[2]', '0.1.5.0'),
    ('f0990a1ef3e33aabd5cf5abe9a783e1a599e71df026cfff57c6d1d8d0ee5ed00', 0, '6e497939ee155b90561b1377f5d81939a4c8163281d5f401fb739d7f9104ed30', 0, 'resourceManifest.resources[0]', '0.1.3.0'),
    ('f0990a1ef3e33aabd5cf5abe9a783e1a599e71df026cfff57c6d1d8d0ee5ed00', 0, 'b601a1b2678fc09c84d445d0593b2d51c279f420f7c22ae04eb8ec28f320c842', 0, 'resourceManifest.resources[1]', '0.1.3.0'),
    ('f0990a1ef3e33aabd5cf5abe9a783e1a599e71df026cfff57c6d1d8d0ee5ed00', 0, 'eecb25b7e97df8a2ea886de8b1b54fd8b22b1616f3b7009e3d79512ff29a6bbe', 0, 'resourceManifest.resources[2]', '0.1.5.0'),
    ('895846753b3ac310f0d28a108ae25c46530e78546f806cdc20227098da606d48', 0, '21e4bad7f0219776be9180787a1f176b8a93b89296cd4b00b1f2f180aad3a776', 0, 'resourceManifest.resources[0]', '0.1.4.0'),
    ('895846753b3ac310f0d28a108ae25c46530e78546f806cdc20227098da606d48', 0, '76094db13c83211ff9a4629dccdd5c7ba4ecae081bdf41feddc1420f6fb8b665', 0, 'resourceManifest.resources[1]', '0.1.4.0'),
    ('895846753b3ac310f0d28a108ae25c46530e78546f806cdc20227098da606d48', 0, 'd3b3f93b693adb4b3c1737bfbc192dfd05e21931279cb41b30e24557438ee1a7', 0, 'resourceManifest.resources[2]', '0.1.4.0'),
    ('bd61a057a68ce8a28ac1b13817798ffa42ea6815045a043177c9f4da0fd243e9', 0, '21e4bad7f0219776be9180787a1f176b8a93b89296cd4b00b1f2f180aad3a776', 0, 'resources[0]', '0.1.4.0'),
    ('bd61a057a68ce8a28ac1b13817798ffa42ea6815045a043177c9f4da0fd243e9', 0, '76094db13c83211ff9a4629dccdd5c7ba4ecae081bdf41feddc1420f6fb8b665', 0, 'resources[1]', '0.1.4.0'),
    ('bd61a057a68ce8a28ac1b13817798ffa42ea6815045a043177c9f4da0fd243e9', 0, 'd3b3f93b693adb4b3c1737bfbc192dfd05e21931279cb41b30e24557438ee1a7', 0, 'resources[2]', '0.1.4.0'),
    ('551dbaae937345aec3a172f8aaa32939f734f2020d6f7a0a42751fe0f52c2fd9', 0, '21e4bad7f0219776be9180787a1f176b8a93b89296cd4b00b1f2f180aad3a776', 0, 'resourceManifest.resources[0]', '0.1.4.0'),
    ('551dbaae937345aec3a172f8aaa32939f734f2020d6f7a0a42751fe0f52c2fd9', 0, '76094db13c83211ff9a4629dccdd5c7ba4ecae081bdf41feddc1420f6fb8b665', 0, 'resourceManifest.resources[1]', '0.1.4.0'),
    ('551dbaae937345aec3a172f8aaa32939f734f2020d6f7a0a42751fe0f52c2fd9', 0, 'd3b3f93b693adb4b3c1737bfbc192dfd05e21931279cb41b30e24557438ee1a7', 0, 'resourceManifest.resources[2]', '0.1.4.0'),
    ('24d2f94e9668daa771fbb11ee0dce1563425e40689d75cef3d71bd1b5702076a', 0, '50573aa9f19338e5a2b04ecf4814ddfe7e5064978b3936bda482dbbff5922aa9', 0, 'resourceManifest.resources[0]', '25.0.1.0'),
    ('600c8c75ee7b4238e0a50baab139d4d818a823b36a82fe0587ad15c1260f13ad', 0, '80f0fee1fc372b19c6f495be41eb0bd4575b4ad58ac2fdaa12d93dde7839370b', 0, 'resources[0]', '23.0.0.50'),
    ('7260b2c583e06b5d4292852959bb7b8d657549d2d31d08f82ba89cebc680bdfb', 0, '50573aa9f19338e5a2b04ecf4814ddfe7e5064978b3936bda482dbbff5922aa9', 0, 'resources[0]', '25.0.1.0'),
    ('5938d8622e215c3104b9711749889f01967d54edc7a9c8ca905b6008e2f2d120', 0, '44cf66a6fffffde1072f101f07fafc4d1490bf0efb7f8a0beffcc58cf4076e21', 1, 'resourceManifest.resources[0]', '0.1.5.0'),
    ('e0de5ae3260e04768805c059dacd1d02720202b20f4753f235f7a3e08cc21631', 0, '840128a4f3b8d5c9d04fc60967136a635dbf7fe9f1134b2be0e8d140f348b542', 0, 'resourceManifest.resources[0]', '1.2.2.0'),
    ('e0de5ae3260e04768805c059dacd1d02720202b20f4753f235f7a3e08cc21631', 0, '663021d9f3ec1cc66e34583a47e1fdbcbfcc35456f1fc04782ef6032d42078e3', 0, 'resourceManifest.resources[1]', '23.0.0.0'),
    ('e0de5ae3260e04768805c059dacd1d02720202b20f4753f235f7a3e08cc21631', 0, 'cd5c94cbe4cdb3a873671a8e328ac1c5ad3df3af266353b2359f7e5c48c4034f', 0, 'resourceManifest.resources[2]', '23.0.0.0'),
    ('e0de5ae3260e04768805c059dacd1d02720202b20f4753f235f7a3e08cc21631', 0, 'f8b45def7d6e8901efc41fe44098d1c7c7e01f785450ff8eb9f86498d24b0639', 0, 'resourceManifest.resources[3]', '23.0.0.0'),
    ('e0de5ae3260e04768805c059dacd1d02720202b20f4753f235f7a3e08cc21631', 0, '821ba042908d3bcdc5bf7e099c1a1160bbb1246f62184ab63a85ce6f752fa101', 0, 'resourceManifest.resources[4]', '1.0.2.0'),
    ('e3eda9ef3fc946aced8987559b7ec94b0f2b59a05e25045cc16275990a5024be', 0, '840128a4f3b8d5c9d04fc60967136a635dbf7fe9f1134b2be0e8d140f348b542', 0, 'resources[0]', '1.2.2.0'),
    ('e3eda9ef3fc946aced8987559b7ec94b0f2b59a05e25045cc16275990a5024be', 0, '663021d9f3ec1cc66e34583a47e1fdbcbfcc35456f1fc04782ef6032d42078e3', 0, 'resources[1]', '23.0.0.0'),
    ('e3eda9ef3fc946aced8987559b7ec94b0f2b59a05e25045cc16275990a5024be', 0, 'cd5c94cbe4cdb3a873671a8e328ac1c5ad3df3af266353b2359f7e5c48c4034f', 0, 'resources[2]', '23.0.0.0'),
    ('e3eda9ef3fc946aced8987559b7ec94b0f2b59a05e25045cc16275990a5024be', 0, 'f8b45def7d6e8901efc41fe44098d1c7c7e01f785450ff8eb9f86498d24b0639', 0, 'resources[3]', '23.0.0.0'),
    ('e3eda9ef3fc946aced8987559b7ec94b0f2b59a05e25045cc16275990a5024be', 0, '821ba042908d3bcdc5bf7e099c1a1160bbb1246f62184ab63a85ce6f752fa101', 0, 'resources[4]', '1.0.2.0'),
    ('7d3db0263b08304cee228ecbe4a3bc6c6007bcde83b0fdb6861b2c53e1cd7c3c', 0, 'f8b45def7d6e8901efc41fe44098d1c7c7e01f785450ff8eb9f86498d24b0639', 0, 'resourceManifest.resources[0]', '23.0.0.0'),
    ('7d3db0263b08304cee228ecbe4a3bc6c6007bcde83b0fdb6861b2c53e1cd7c3c', 0, '663021d9f3ec1cc66e34583a47e1fdbcbfcc35456f1fc04782ef6032d42078e3', 0, 'resourceManifest.resources[1]', '23.0.0.0'),
    ('7d3db0263b08304cee228ecbe4a3bc6c6007bcde83b0fdb6861b2c53e1cd7c3c', 0, 'cd5c94cbe4cdb3a873671a8e328ac1c5ad3df3af266353b2359f7e5c48c4034f', 0, 'resourceManifest.resources[2]', '23.0.0.0'),
    ('0158c390f56a46d74a4c2b540bbe18f4c5f04d37ff742f457215f4501bb727a4', 0, 'f8b45def7d6e8901efc41fe44098d1c7c7e01f785450ff8eb9f86498d24b0639', 0, 'resources[0]', '23.0.0.0'),
    ('0158c390f56a46d74a4c2b540bbe18f4c5f04d37ff742f457215f4501bb727a4', 0, '663021d9f3ec1cc66e34583a47e1fdbcbfcc35456f1fc04782ef6032d42078e3', 0, 'resources[1]', '23.0.0.0'),
    ('0158c390f56a46d74a4c2b540bbe18f4c5f04d37ff742f457215f4501bb727a4', 0, 'cd5c94cbe4cdb3a873671a8e328ac1c5ad3df3af266353b2359f7e5c48c4034f', 0, 'resources[2]', '23.0.0.0'),
    ('d5e521dc05b9ef79e9d5a3875b00943d043be0307da60e05e72d2f103f29083f', 0, '9138214475273e60643f4b759129b9a9378d5db6e2e84ae39745564281e91a3e', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('d5e521dc05b9ef79e9d5a3875b00943d043be0307da60e05e72d2f103f29083f', 0, '7bd657cc2ae6608f5c44f8ee4ad3dc363e810bfcbd0ec2f73b1be747a1b72b23', 0, 'resourceManifest.resources[1]', '24.0.0.0'),
    ('d5e521dc05b9ef79e9d5a3875b00943d043be0307da60e05e72d2f103f29083f', 0, '3486a67b8c202c723fb7938ca8f8772682ba95adad1206952ab9657dde6efda7', 0, 'resourceManifest.resources[2]', '24.0.0.0'),
    ('60e4a8f04a234a77a454a965679d7a238f04924a48c9d0fa7f81708ddca573fa', 0, '7bd657cc2ae6608f5c44f8ee4ad3dc363e810bfcbd0ec2f73b1be747a1b72b23', 0, 'resources[0]', '24.0.0.0'),
    ('60e4a8f04a234a77a454a965679d7a238f04924a48c9d0fa7f81708ddca573fa', 0, '9138214475273e60643f4b759129b9a9378d5db6e2e84ae39745564281e91a3e', 0, 'resources[1]', '24.0.0.0'),
    ('60e4a8f04a234a77a454a965679d7a238f04924a48c9d0fa7f81708ddca573fa', 0, '3486a67b8c202c723fb7938ca8f8772682ba95adad1206952ab9657dde6efda7', 0, 'resources[2]', '24.0.0.0'),
    ('c73803d377a3603573bf73310ecdd54a44154aba53e9011fbcf488c9dd62c393', 0, '9138214475273e60643f4b759129b9a9378d5db6e2e84ae39745564281e91a3e', 0, 'resources[0]', '24.0.0.0'),
    ('c73803d377a3603573bf73310ecdd54a44154aba53e9011fbcf488c9dd62c393', 0, '7bd657cc2ae6608f5c44f8ee4ad3dc363e810bfcbd0ec2f73b1be747a1b72b23', 0, 'resources[1]', '24.0.0.0'),
    ('c73803d377a3603573bf73310ecdd54a44154aba53e9011fbcf488c9dd62c393', 0, '3486a67b8c202c723fb7938ca8f8772682ba95adad1206952ab9657dde6efda7', 0, 'resources[2]', '24.0.0.0'),
    ('c73803d377a3603573bf73310ecdd54a44154aba53e9011fbcf488c9dd62c393', 1, '9138214475273e60643f4b759129b9a9378d5db6e2e84ae39745564281e91a3e', 0, 'resources[0]', '24.0.0.0'),
    ('c73803d377a3603573bf73310ecdd54a44154aba53e9011fbcf488c9dd62c393', 1, '7bd657cc2ae6608f5c44f8ee4ad3dc363e810bfcbd0ec2f73b1be747a1b72b23', 0, 'resources[1]', '24.0.0.0'),
    ('c73803d377a3603573bf73310ecdd54a44154aba53e9011fbcf488c9dd62c393', 1, '3486a67b8c202c723fb7938ca8f8772682ba95adad1206952ab9657dde6efda7', 0, 'resources[2]', '24.0.0.0'),
    ('c73803d377a3603573bf73310ecdd54a44154aba53e9011fbcf488c9dd62c393', 2, '9138214475273e60643f4b759129b9a9378d5db6e2e84ae39745564281e91a3e', 0, 'resources[0]', '24.0.0.0'),
    ('c73803d377a3603573bf73310ecdd54a44154aba53e9011fbcf488c9dd62c393', 2, '7bd657cc2ae6608f5c44f8ee4ad3dc363e810bfcbd0ec2f73b1be747a1b72b23', 0, 'resources[1]', '24.0.0.0'),
    ('c73803d377a3603573bf73310ecdd54a44154aba53e9011fbcf488c9dd62c393', 2, '3486a67b8c202c723fb7938ca8f8772682ba95adad1206952ab9657dde6efda7', 0, 'resources[2]', '24.0.0.0'),
    ('cb6400e17ce76a912dedd6022c2a3e2f9cd9f41f37b36113a10527de75270433', 0, '7bd657cc2ae6608f5c44f8ee4ad3dc363e810bfcbd0ec2f73b1be747a1b72b23', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('cb6400e17ce76a912dedd6022c2a3e2f9cd9f41f37b36113a10527de75270433', 0, '9138214475273e60643f4b759129b9a9378d5db6e2e84ae39745564281e91a3e', 0, 'resourceManifest.resources[1]', '24.0.0.0'),
    ('cb6400e17ce76a912dedd6022c2a3e2f9cd9f41f37b36113a10527de75270433', 0, '3486a67b8c202c723fb7938ca8f8772682ba95adad1206952ab9657dde6efda7', 0, 'resourceManifest.resources[2]', '24.0.0.0'),
    ('ed6284f57e233c503cb7361c75dc7edf356b41bf75d4b1eb1141309913309370', 0, 'dd7002a00e9366fd8f0f7ae425af57567a8756e8e8e09bec45f6556df9390651', 0, 'resourceManifest.resources[0]', '24.0.1.0'),
    ('ed6284f57e233c503cb7361c75dc7edf356b41bf75d4b1eb1141309913309370', 0, '6eddaf3357fc40152000902a36c86e600874d8b2cae8fcd9a55de0bf5a8ea287', 0, 'resourceManifest.resources[1]', '24.0.1.0'),
    ('ed6284f57e233c503cb7361c75dc7edf356b41bf75d4b1eb1141309913309370', 0, 'e6eb2f7714878cc4205028b560a3773bfef8ae828fb66e60b461cf006775b45c', 0, 'resourceManifest.resources[2]', '24.0.1.0'),
    ('d3cd9c4bcdeb8654c81f1e52806bb9d5cf4f6795f793052e73d9530035c274b3', 0, 'dd7002a00e9366fd8f0f7ae425af57567a8756e8e8e09bec45f6556df9390651', 0, 'resources[0]', '24.0.1.0'),
    ('d3cd9c4bcdeb8654c81f1e52806bb9d5cf4f6795f793052e73d9530035c274b3', 0, '6eddaf3357fc40152000902a36c86e600874d8b2cae8fcd9a55de0bf5a8ea287', 0, 'resources[1]', '24.0.1.0'),
    ('d3cd9c4bcdeb8654c81f1e52806bb9d5cf4f6795f793052e73d9530035c274b3', 0, 'e6eb2f7714878cc4205028b560a3773bfef8ae828fb66e60b461cf006775b45c', 0, 'resources[2]', '24.0.1.0'),
    ('34cc2b44ecfc0be676bff9c1bd3d9bf50e6962ae1ec95fa05044637327fb9c0a', 0, '8a60bdf72b2f995c80b252c71352a5aa21b044313c4ed278db70e39f23cb94cd', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('34cc2b44ecfc0be676bff9c1bd3d9bf50e6962ae1ec95fa05044637327fb9c0a', 0, '79163471a5a693776ae19b34f574e9eb34f8aef246eff545c688195c4bb67573', 0, 'resourceManifest.resources[1]', '24.0.0.0'),
    ('34cc2b44ecfc0be676bff9c1bd3d9bf50e6962ae1ec95fa05044637327fb9c0a', 0, 'b4f85facd8ad656c8211f2669414a604f6e45396a80b476a353fdd0dc7b3aad8', 0, 'resourceManifest.resources[2]', '24.0.0.0'),
    ('a83cb7484bfa3fba8803e41e85cf0d520054862c3f19f5e2cd2d28ac4dc6c8ce', 0, 'acd6655d55ee521a2f4ea031b6fe18d5bca84c2f8a24cc2c72ecd6ff5fc2bf98', 0, 'resourceManifest.resources[0]', '24.0.0.0'),
    ('a83cb7484bfa3fba8803e41e85cf0d520054862c3f19f5e2cd2d28ac4dc6c8ce', 0, 'ffd8ca15f0ba0026688a3a1656b1ebd29691024b3f345093dbcaa801c0e2bb52', 0, 'resourceManifest.resources[1]', '24.0.0.0'),
    ('03ff2b699ca2c13193e37eef2ef271ec60e8d6c89ea826668e35a2c6c9c8575a', 0, 'a061d813091079ee6daf7b9d5ae0c31d9a685360c3a3dc8c7485a3fabb139e65', 0, 'resources[0]', '24.0.0.50'),
    ('03ff2b699ca2c13193e37eef2ef271ec60e8d6c89ea826668e35a2c6c9c8575a', 0, 'ce94488e43845e9350d057dc8132a94152c2176ad2260bfe0dbcb383392bd952', 0, 'resources[1]', '24.0.0.50'),
    ('988d9ee178a11cc01419621675989ec97f84308238a403652cb2efb8971e739b', 0, 'acd6655d55ee521a2f4ea031b6fe18d5bca84c2f8a24cc2c72ecd6ff5fc2bf98', 0, 'resources[0]', '24.0.0.0'),
    ('988d9ee178a11cc01419621675989ec97f84308238a403652cb2efb8971e739b', 0, 'ffd8ca15f0ba0026688a3a1656b1ebd29691024b3f345093dbcaa801c0e2bb52', 0, 'resources[1]', '24.0.0.0'),
    ('3659344af450438cb1cb09375c74eff98e530bd6244ba129b7407d6b37682fa0', 0, '479c9bad895f070010dbf845d14dc8208674b83717afb3d8434dff1505b7eb16', 0, 'resourceManifest.resources[0]', '24.0.1.0'),
    ('3659344af450438cb1cb09375c74eff98e530bd6244ba129b7407d6b37682fa0', 0, '5fea0f95dc1138d1a24c81db6665ad71a028ad11b19823217324708663b9c750', 0, 'resourceManifest.resources[1]', '24.0.1.0'),
    ('3659344af450438cb1cb09375c74eff98e530bd6244ba129b7407d6b37682fa0', 0, '0d4e7826d77ba78dee0903df86ff9e22e217ee7758b38f6f6d2d9b06818b7d10', 0, 'resourceManifest.resources[2]', '24.0.1.0'),
    ('4255c3fa30bfc7630ac5ac375d3a624198bb1494ff02a48d03fe27b08af37f43', 0, '479c9bad895f070010dbf845d14dc8208674b83717afb3d8434dff1505b7eb16', 0, 'resources[0]', '24.0.1.0'),
    ('4255c3fa30bfc7630ac5ac375d3a624198bb1494ff02a48d03fe27b08af37f43', 0, '5fea0f95dc1138d1a24c81db6665ad71a028ad11b19823217324708663b9c750', 0, 'resources[1]', '24.0.1.0'),
    ('4255c3fa30bfc7630ac5ac375d3a624198bb1494ff02a48d03fe27b08af37f43', 0, '0d4e7826d77ba78dee0903df86ff9e22e217ee7758b38f6f6d2d9b06818b7d10', 0, 'resources[2]', '24.0.1.0'),
    ('43ab851f8624260ac50200aa136316cfd8335cee3fa1a4578e30dfadf7b93a9c', 0, '663021d9f3ec1cc66e34583a47e1fdbcbfcc35456f1fc04782ef6032d42078e3', 0, 'resourceManifest.resources[0]', '23.0.0.0'),
    ('43ab851f8624260ac50200aa136316cfd8335cee3fa1a4578e30dfadf7b93a9c', 0, 'cd5c94cbe4cdb3a873671a8e328ac1c5ad3df3af266353b2359f7e5c48c4034f', 0, 'resourceManifest.resources[1]', '23.0.0.0'),
    ('43ab851f8624260ac50200aa136316cfd8335cee3fa1a4578e30dfadf7b93a9c', 0, 'f8b45def7d6e8901efc41fe44098d1c7c7e01f785450ff8eb9f86498d24b0639', 0, 'resourceManifest.resources[2]', '23.0.0.0'),
    ('43ab851f8624260ac50200aa136316cfd8335cee3fa1a4578e30dfadf7b93a9c', 0, '821ba042908d3bcdc5bf7e099c1a1160bbb1246f62184ab63a85ce6f752fa101', 0, 'resourceManifest.resources[3]', '1.0.2.0'),
    ('51a9104b2e2f5ef86fcabaa421dafa5ef5812187ed9040702fc1fe887d4d86c6', 0, '59a05c4aebe6a04eeb5159842d75b9b8cad3a79c8ac5d831cea7eaad15b32257', 0, 'resourceManifest.resources[0]', '25.0.0.0'),
    ('51a9104b2e2f5ef86fcabaa421dafa5ef5812187ed9040702fc1fe887d4d86c6', 0, '01603aab5c1643c376cc1cdce86690fa6efdf145142be11589b01524ca0ed761', 0, 'resourceManifest.resources[1]', '25.0.0.0'),
    ('51a9104b2e2f5ef86fcabaa421dafa5ef5812187ed9040702fc1fe887d4d86c6', 0, '41b3202af490adefdd8ed4864e05242c362ec74ae5d9f24a35a44a3dd93d5723', 0, 'resourceManifest.resources[2]', '25.0.0.0'),
    ('51a9104b2e2f5ef86fcabaa421dafa5ef5812187ed9040702fc1fe887d4d86c6', 0, '821ba042908d3bcdc5bf7e099c1a1160bbb1246f62184ab63a85ce6f752fa101', 0, 'resourceManifest.resources[3]', '1.0.2.0'),
    ('1c575666f7ac2f7030ae6572d7d6ee98da5d95362c5adb59e34c2dece5833f61', 0, '59a05c4aebe6a04eeb5159842d75b9b8cad3a79c8ac5d831cea7eaad15b32257', 0, 'resources[0]', '25.0.0.0'),
    ('1c575666f7ac2f7030ae6572d7d6ee98da5d95362c5adb59e34c2dece5833f61', 0, '01603aab5c1643c376cc1cdce86690fa6efdf145142be11589b01524ca0ed761', 0, 'resources[1]', '25.0.0.0'),
    ('1c575666f7ac2f7030ae6572d7d6ee98da5d95362c5adb59e34c2dece5833f61', 0, '41b3202af490adefdd8ed4864e05242c362ec74ae5d9f24a35a44a3dd93d5723', 0, 'resources[2]', '25.0.0.0'),
    ('1c575666f7ac2f7030ae6572d7d6ee98da5d95362c5adb59e34c2dece5833f61', 0, '821ba042908d3bcdc5bf7e099c1a1160bbb1246f62184ab63a85ce6f752fa101', 0, 'resources[3]', '1.0.2.0'),
    ('a2c1ff2fa0820eb339ee418701ea5b9985e886393cceba97d44cfaf763d4da10', 0, 'f8b45def7d6e8901efc41fe44098d1c7c7e01f785450ff8eb9f86498d24b0639', 0, 'resourceManifest.resources[0]', '23.0.0.0'),
    ('a2c1ff2fa0820eb339ee418701ea5b9985e886393cceba97d44cfaf763d4da10', 0, '663021d9f3ec1cc66e34583a47e1fdbcbfcc35456f1fc04782ef6032d42078e3', 0, 'resourceManifest.resources[1]', '23.0.0.0'),
    ('a2c1ff2fa0820eb339ee418701ea5b9985e886393cceba97d44cfaf763d4da10', 0, 'cd5c94cbe4cdb3a873671a8e328ac1c5ad3df3af266353b2359f7e5c48c4034f', 0, 'resourceManifest.resources[2]', '23.0.0.0'),
    ('764436cd0dc6835b67a87e3098d1672c7f61c103e420d4282d9491d937287ad3', 0, '34ffcd6d35a51cbe968e8d45fb5d8802392ea133200634f1d415e30ab39e1a29', 0, 'resourceManifest.resources[0]', '26.0.2.0'),
    ('764436cd0dc6835b67a87e3098d1672c7f61c103e420d4282d9491d937287ad3', 0, '0c8ad24c6669b19e1edca3368c05b467bb63a662026e427c2389a1e6c1bb2a15', 0, 'resourceManifest.resources[1]', '26.0.2.0'),
    ('764436cd0dc6835b67a87e3098d1672c7f61c103e420d4282d9491d937287ad3', 0, '5cf8f7b7df412163cf0d4bc8f8ebc8acf5f676f2dcb17488a1a575b40fb33c7d', 0, 'resourceManifest.resources[2]', '26.0.2.0'),
    ('0a399370dfffb080cc6706cb7ba0b119a4d6482c1a96c7c6a7febbfb521acaaa', 0, '34ffcd6d35a51cbe968e8d45fb5d8802392ea133200634f1d415e30ab39e1a29', 0, 'resources[0]', '26.0.2.0'),
    ('0a399370dfffb080cc6706cb7ba0b119a4d6482c1a96c7c6a7febbfb521acaaa', 0, '0c8ad24c6669b19e1edca3368c05b467bb63a662026e427c2389a1e6c1bb2a15', 0, 'resources[1]', '26.0.2.0'),
    ('0a399370dfffb080cc6706cb7ba0b119a4d6482c1a96c7c6a7febbfb521acaaa', 0, '5cf8f7b7df412163cf0d4bc8f8ebc8acf5f676f2dcb17488a1a575b40fb33c7d', 0, 'resources[2]', '26.0.2.0'),
    ('41be48c3969640021a9ff9f5f392aa2de8e27d948cce04e89d0274f482993b5c', 0, '44cf66a6fffffde1072f101f07fafc4d1490bf0efb7f8a0beffcc58cf4076e21', 2, 'resourceManifest.resources[0]', '0.1.5.0'),
    ('98608b79e6e008fed6245e3b99adaae5eba59c50202d98f2b352fad608e6e54d', 0, '1544d6cba1844f35c863d4b540fb68cb037b5f3cb86fad08705f9b000c94b83f', 0, 'resourceManifest.resources[0]', '2.0.16.0'),
    ('74ca380798508507dad1c4cbf297b6acac261077204c8fc4a7b26371714287cf', 0, '1544d6cba1844f35c863d4b540fb68cb037b5f3cb86fad08705f9b000c94b83f', 0, 'resources[0]', '2.0.16.0'),
    ('342c95aec5b9844b6ae1a1b32e129b52fd6a6b279c1127164ecd26b8a62c0b6f', 0, 'd94bf9566b12aea8fbc831573884f689f33f89eaee9e66b4f3c1479785f9ad37', 0, 'resourceManifest.resources[0]', '3.0.23.0'),
)

# The extraction totals include repeated originals. These paths are examples from
# the package listing, independent of PID ownership and of the Windows INF index.
ENGINE = {
    'javascript': 4417, 'source_maps': 3876, 'initial_candidates': 35,
    'examples': {
        'USB': ['electron/UsbRzDeviceAction.js'],
        'Bluetooth': ['electron/modules/noble/index.js', 'electron/modules/noble/endpoint-detect/index.js',
                      'electron/modules/noble/strategy/protocol30.js', 'electron/modules/noble/strategy/protocol40.js'],
        'HID': ['electron/modules/hidHardwareEvents/index.js'],
        'Lighting and Chroma': ['electron/modules/lighting/ffiLightingDriver.js',
                                 'electron/modules/LampArray/LampArrayAction.js'],
        'Application manifest': ['public/manifest.json'],
    }
}
SDK_PATHS = (
    '/files/synapse/FirmwareUpdater/FirmwareUpdaterSDK_v1.0.1.031300.dll',
    '/files/synapse/FirmwareUpdater/Library/Razer_Upgrade_SDK_V25_v1.2.0.dll',
)


# Extra occurrences of the same full member path in the selected file types.
REPEATED_PATHS = {
    '024cc90622fa3646d457736084d8954265dd88dc37c8b0bd9a80f4fd52aa6050': 12,
    '05b076d2b6e184ec0d9ae3c05ce5c489444374d742e8411c6b9a6f63c5aab0ec': 2,
    '06bd78f6376c2b6aba452185663cf48a4fb594a987788174bb749410be22c213': 13,
    '07fa4dc2f954524a4968fefce4f3f1986d98857063a902479aa7f6251d98a959': 6,
    '10ec1bde88fa1cd7f84d641a5ab209456e185a7d882937ddd94c8a493b4f2a39': 8,
    '302b4ab125e11ce18c42e21e009b11753af3ec5478ac339585e108350a69134b': 8,
    '31b3f57d8a5104bf0426f37087cbede5a3989a4d469115f76b99b449f44eb253': 6,
    '377dcb2f4de7bd19c444629e8eb2b50ca2a678a06185f25fad254596034b9b1e': 8,
    '388397c1cedb998de7b3f44b145196d956bc032c6f4cb733937c0641112a3148': 9,
    '45312f551827697f5795229a03e25cba5e53cdda6235d7b539e81e3474d74902': 6,
    '519c3aa18f27b89978915ea6783125d5a6741f81f6cbf62bd4fa7209d60ea244': 6,
    '54796dbcf01cdc9144b5b1f5a640f528ed70a984ab6eb67220970f9069db08f1': 12,
    '563c693f579c29a6ddf1dd0783e7a7c9d547dbf3c4360922550a25055797c768': 12,
    '5acc731a3d33becf5beae76b7b9cadfd5934afdb17ca905e2b7612ad8cb846c9': 10,
    '5c25ba25453f5f73175e0aa1f5812c3ea0e77ec3c5550f1301a77edbf93685cf': 11,
    '6003fef707d9b3f065b862386ea5f9341f3e46f708d39ae3416f208b38a38c2c': 10,
    '64e2ea00e2ee22ac36663b2631bf14985c607d54d13b1d504d292ece54e68761': 6,
    '781a9a046e82afdd199cf3ab75baf925576ead16c523e139972729637dd14f90': 8,
    '890c39d007168305f13cdea32c2f4dca9a08f904b5337a3b1b00ea04582917f4': 4,
    '8efecf77cb673c11a6eb23822bf022ed5d8864b07dd884eb6f35be22facc7d4c': 10,
    'a13ebbdfb62c56005d7d76be5a4a15b301d3f6b6e577858042f793f017a34801': 8,
    'b55a4169c2b402f6f61a68f4863a8a26546e73994b8e270d752caec054dc41d2': 12,
    'b5eeaf3fb8c12da56a85f947c069b13732170e01dadaff7ef77db94a78d24a2d': 10,
    'c86c8c0ebedc360bf7fee864bb379e3bae998e7bbe0c92467df255cad9119935': 8,
    'd785f07d4aae15c5c3ce6490eaae9c518b71a60f3f0d53d726d0187c96642a28': 10,
    'df924f77a611a8c874568113c061958233fb58964b8355d64b05d24f53dcb846': 6,
    'e09599fcc40f1002d3942cc7b172b3b13072b3155e26a1d6eb42c7d455ee46a4': 8,
    'f6222979598b0b1e004e817a88109bc7cc50ce96ef0723a1d8892dde955a00bc': 6,
}


def directly_linked(data):
    """Use exact product/digest links. Keep indirect declarations and shared receivers apart."""
    links = defaultdict(set)
    for h, f in data['files'].items():
        for k in f['products']:
            links[k].add(h)
    for k, r in data['devices'].items():
        links[k].update(r['packages'])
    return links


def records_for(data, key):
    return {h: data['files'][h] for h in data['devices'][key]['model_records']}


def attach(data):
    """Enrich a fresh copy only. All archive operations continue to use the immutable snapshot."""
    from tools import device_details
    device_details.attach(data)
    dev, files = data['devices'], data['files']
    groups, references = defaultdict(list), defaultdict(set)
    by_url = defaultdict(list)
    manifests, dirs = set(), set()
    links = directly_linked(data)
    for k, r in dev.items():
        groups[r['model']].append(k)
        for match in r['matches']:
            for ref in match.get('companions', ()):
                if not ref['listed']:
                    windows = ref['kind'] == 'sys' and ref['path'].casefold() == 'mshidkmdf.sys'
                    ref['origin'] = 'Windows component' if windows else 'INF reference'
    for h, f in files.items():
        if h in REPEATED_PATHS:
            f['directory']['repeated'] = REPEATED_PATHS[h]
        if f['kind'] == 'manifest':
            dirs.update(f['products'])
            manifests.update(f['urls'])
        else:
            for url in f['urls']:
                by_url[url].append(h)
        for k in f.get('referenced_by', ()):
            references[k].add(h)
    for h, i, package, j, field, version in DECLARATIONS:
        files[h].setdefault('declarations', []).append([i, package, j, field, version])
        files[package].setdefault('declared_in', []).append([h, i, j, field, version])
    for key, names in ALTERNATE_NAMES.items():
        dev[key]['alternate_names'] = names
    for name, keys in SOURCE_ROLES.items():
        for key in keys:
            dev[key]['source_role'] = name
    for group in groups.values():
        keys = sorted(group)
        hashes = set().union(*(links[k] for k in keys))
        records = sorted(hashes)
        other = sorted(set().union(*(references[k] for k in keys)) - hashes)
        for k in keys:
            dev[k].update(hardware_id=k in HARDWARE_IDS, directory=k in dirs, connections=keys,
                          direct_records=sorted(links[k]), model_records=records, references=other)
    from tools import device_references
    device_references.attach(data)
    data['meta']['models'] = len(groups)
    counts = Counter(r['kind'] for r in files.values())
    buses = Counter(bus for r in dev.values() for bus in {m['bus'] for m in r['matches']})
    data['discovery'] = {
        'alternate_names': sum(map(len, ALTERNATE_NAMES.values())),
        'hardware_ids': sorted(HARDWARE_IDS), 'directories': sorted(dirs),
        'original_manifests': 301, 'manifest_urls': len(manifests), 'unique_manifests': counts['manifest'],
        'declarations': len(DECLARATIONS), 'binary_urls': dict(sorted(by_url.items())),
        'preserved_binaries': sum(n for kind, n in counts.items() if kind not in ('unresolved', 'manifest')),
        'sha256_matched': counts['manufacturer'], 'md5_matched': counts['application'],
        'counts': dict(counts), 'buses': dict(buses), 'engine': ENGINE, 'updater_sdk': list(SDK_PATHS),
        'versions': sum(len(r['packages']) > 1 for r in dev.values()),
        'models_with_records': len({r['model'] for r in dev.values() if r['model_records']}),
    }


def report(data):
    m, c = data['meta'], data['discovery']
    a, b = c['sha256_matched'], c['md5_matched']
    engine = c['engine']
    print(f"All devices  |  {m['models']} models  |  {m['connections']} connection IDs  |  {len(data['files'])} archive identities")
    print(f"Extraction  |  {len(c['hardware_ids'])} hardware IDs  |  {len(c['directories'])} product directories")
    print(f"Product names  |  {c['alternate_names']} additional edition and bundle names under {len(ALTERNATE_NAMES)} IDs")
    print(f"Manifests  |  {c['original_manifests']} files  |  {c['manifest_urls']} URLs  |  {c['unique_manifests']} unique  |  {c['declarations']} declarations")
    print(f"Binaries  |  {len(c['binary_urls'])} URLs  |  {c['preserved_binaries']} preserved in extraction  |  {a+b} checksum matches ({a} SHA-256, {b} MD5)")
    print(f"Windows  |  {m['packages']} drivers  |  {m['inf']} INF entries  |  {m['model_fields']} model fields  |  {m['driver_ids']} IDs")
    print('  |  '.join(f'{key.title()} {v}' for key, v in m['feature_counts'].items()))
    print(f"RazerAppEngine  |  {engine['javascript']:,} JS  |  {engine['source_maps']:,} maps  |  {engine['initial_candidates']} initial candidates")
    print(f"Device details  |  {m['details']} IDs  |  {m['supplemented']} IDs with additional feature information")
    print(f"Archive coverage  |  {c['models_with_records']} models with direct records")

