// Country codes and display names derived from OpenMili naming (GPL-3.0-or-later).
pub static COUNTRY_INFO: &[(&str, &str, &str)] = &[
    ("JP", "Japan", "日本"),
    ("KR", "Korea Republic of", "韩国"),
    ("US", "United States", "美国"),
    ("GB", "United Kingdom", "英国"),
    ("DE", "Germany", "德国"),
    ("FR", "France", "法国"),
    ("CA", "Canada", "加拿大"),
    ("AU", "Australia", "澳大利亚"),
    ("SG", "Singapore", "新加坡"),
    ("HK", "Hong Kong", "中国香港"),
    ("TW", "Taiwan", "中国台湾"),
    ("CN", "China", "中国"),
    ("RU", "Russian Federation", "俄罗斯"),
    ("TH", "Thailand", "泰国"),
    ("VN", "Viet Nam", "越南"),
    ("ID", "Indonesia", "印度尼西亚"),
    ("MY", "Malaysia", "马来西亚"),
    ("PH", "Philippines", "菲律宾"),
    ("IN", "India", "印度"),
    ("NL", "Netherlands", "荷兰"),
    ("CH", "Switzerland", "瑞士"),
    ("SE", "Sweden", "瑞典"),
    ("NO", "Norway", "挪威"),
    ("FI", "Finland", "芬兰"),
    ("DK", "Denmark", "丹麦"),
    ("AT", "Austria", "奥地利"),
    ("BE", "Belgium", "比利时"),
    ("PL", "Poland", "波兰"),
    ("UA", "Ukraine", "乌克兰"),
    ("RO", "Romania", "罗马尼亚"),
    ("BG", "Bulgaria", "保加利亚"),
    ("HU", "Hungary", "匈牙利"),
    ("GR", "Greece", "希腊"),
    ("PT", "Portugal", "葡萄牙"),
    ("ES", "Spain", "西班牙"),
    ("IT", "Italy", "意大利"),
    ("CZ", "Czechia", "捷克"),
    ("SK", "Slovakia", "斯洛伐克"),
    ("TR", "Turkey", "土耳其"),
    ("IR", "Iran", "伊朗"),
    ("IQ", "Iraq", "伊拉克"),
    ("IL", "Israel", "以色列"),
    ("AE", "United Arab Emirates", "阿联酋"),
    ("SA", "Saudi Arabia", "沙特阿拉伯"),
    ("BR", "Brazil", "巴西"),
    ("AR", "Argentina", "阿根廷"),
    ("CL", "Chile", "智利"),
    ("MX", "Mexico", "墨西哥"),
    ("CO", "Colombia", "哥伦比亚"),
    ("PE", "Peru", "秘鲁"),
    ("VE", "Venezuela", "委内瑞拉"),
    ("EC", "Ecuador", "厄瓜多尔"),
    ("NZ", "New Zealand", "新西兰"),
    ("ZA", "South Africa", "南非"),
    ("EG", "Egypt", "埃及"),
    ("NG", "Nigeria", "尼日利亚"),
    ("KE", "Kenya", "肯尼亚"),
    ("MA", "Morocco", "摩洛哥"),
    ("MD", "Moldova", "摩尔多瓦"),
    ("KZ", "Kazakhstan", "哈萨克斯坦"),
    ("UZ", "Uzbekistan", "乌兹别克斯坦"),
    ("GE", "Georgia", "格鲁吉亚"),
    ("AM", "Armenia", "亚美尼亚"),
    ("AZ", "Azerbaijan", "阿塞拜疆"),
    ("RS", "Serbia", "塞尔维亚"),
    ("HR", "Croatia", "克罗地亚"),
    ("SI", "Slovenia", "斯洛文尼亚"),
    ("EE", "Estonia", "爱沙尼亚"),
    ("LV", "Latvia", "拉脱维亚"),
    ("LT", "Lithuania", "立陶宛"),
    ("CY", "Cyprus", "塞浦路斯"),
    ("MT", "Malta", "马耳他"),
    ("LU", "Luxembourg", "卢森堡"),
    ("IE", "Ireland", "爱尔兰"),
    ("IS", "Iceland", "冰岛"),
    ("PA", "Panama", "巴拿马"),
    ("CR", "Costa Rica", "哥斯达黎加"),
    ("PK", "Pakistan", "巴基斯坦"),
    ("BD", "Bangladesh", "孟加拉国"),
    ("MM", "Myanmar", "缅甸"),
    ("KH", "Cambodia", "柬埔寨"),
    ("LA", "Laos", "老挝"),
    ("NP", "Nepal", "尼泊尔"),
    ("LK", "Sri Lanka", "斯里兰卡"),
    ("AL", "Albania", "阿尔巴尼亚"),
    ("MK", "North Macedonia", "北马其顿"),
    ("BA", "Bosnia and Herzegovina", "波黑"),
    ("ME", "Montenegro", "黑山"),
    ("BY", "Belarus", "白俄罗斯"),
    ("MC", "Monaco", "摩纳哥"),
    ("LI", "Liechtenstein", "列支敦士登"),
    ("AD", "Andorra", "安道尔"),
    ("AF", "Afghanistan", "阿富汗"),
    ("AG", "Antigua and Barbuda", "安提瓜和巴布达"),
    ("AI", "Anguilla", "安圭拉"),
    ("AO", "Angola", "安哥拉"),
    ("AQ", "Antarctica", "南极洲"),
    ("AS", "American Samoa", "美属萨摩亚"),
    ("AW", "Aruba", "阿鲁巴"),
    ("AX", "Åland Islands", "奥兰群岛"),
    ("BB", "Barbados", "巴巴多斯"),
    ("BF", "Burkina Faso", "布基纳法索"),
    ("BI", "Burundi", "布隆迪"),
    ("BJ", "Benin", "贝宁"),
    ("BL", "Saint Barthélemy", "圣巴泰勒米"),
    ("BM", "Bermuda", "百慕大"),
    ("BN", "Brunei", "文莱"),
    ("BO", "Bolivia", "玻利维亚"),
    ("BQ", "Caribbean Netherlands", "加勒比荷兰"),
    ("BS", "Bahamas", "巴哈马"),
    ("BT", "Bhutan", "不丹"),
    ("BV", "Bouvet Island", "布韦岛"),
    ("BW", "Botswana", "博茨瓦纳"),
    ("BZ", "Belize", "伯利兹"),
    ("CC", "Cocos (Keeling) Islands", "科科斯群岛"),
    ("CD", "DR Congo", "刚果（金）"),
    ("CF", "Central African Republic", "中非"),
    ("CG", "Congo", "刚果（布）"),
    ("CI", "Côte d'Ivoire", "科特迪瓦"),
    ("CK", "Cook Islands", "库克群岛"),
    ("CM", "Cameroon", "喀麦隆"),
    ("CU", "Cuba", "古巴"),
    ("CV", "Cabo Verde", "佛得角"),
    ("CW", "Curaçao", "库拉索"),
    ("CX", "Christmas Island", "圣诞岛"),
    ("DJ", "Djibouti", "吉布提"),
    ("DM", "Dominica", "多米尼克"),
    ("DO", "Dominican Republic", "多米尼加"),
    ("DZ", "Algeria", "阿尔及利亚"),
    ("ER", "Eritrea", "厄立特里亚"),
    ("ET", "Ethiopia", "埃塞俄比亚"),
    ("FJ", "Fiji", "斐济"),
    ("FK", "Falkland Islands", "福克兰群岛"),
    ("FM", "Micronesia", "密克罗尼西亚"),
    ("FO", "Faroe Islands", "法罗群岛"),
    ("GA", "Gabon", "加蓬"),
    ("GD", "Grenada", "格林纳达"),
    ("GF", "French Guiana", "法属圭亚那"),
    ("GG", "Guernsey", "根西岛"),
    ("GH", "Ghana", "加纳"),
    ("GI", "Gibraltar", "直布罗陀"),
    ("GL", "Greenland", "格陵兰"),
    ("GM", "Gambia", "冈比亚"),
    ("GN", "Guinea", "几内亚"),
    ("GP", "Guadeloupe", "瓜德罗普"),
    ("GQ", "Equatorial Guinea", "赤道几内亚"),
    (
        "GS",
        "South Georgia and the South Sandwich Islands",
        "南乔治亚岛",
    ),
    ("GU", "Guam", "关岛"),
    ("GW", "Guinea-Bissau", "几内亚比绍"),
    ("GY", "Guyana", "圭亚那"),
    ("HM", "Heard Island and McDonald Islands", "赫德岛"),
    ("HN", "Honduras", "洪都拉斯"),
    ("HT", "Haiti", "海地"),
    ("JE", "Jersey", "泽西岛"),
    ("JM", "Jamaica", "牙买加"),
    ("JO", "Jordan", "约旦"),
    ("KG", "Kyrgyzstan", "吉尔吉斯斯坦"),
    ("KI", "Kiribati", "基里巴斯"),
    ("KM", "Comoros", "科摩罗"),
    ("KN", "Saint Kitts and Nevis", "圣基茨和尼维斯"),
    ("KP", "North Korea", "朝鲜"),
    ("KW", "Kuwait", "科威特"),
    ("KY", "Cayman Islands", "开曼群岛"),
    ("LC", "Saint Lucia", "圣卢西亚"),
    ("LR", "Liberia", "利比里亚"),
    ("LS", "Lesotho", "莱索托"),
    ("LY", "Libya", "利比亚"),
    ("MF", "Saint Martin", "圣马丁"),
    ("MG", "Madagascar", "马达加斯加"),
    ("MH", "Marshall Islands", "马绍尔群岛"),
    ("ML", "Mali", "马里"),
    ("MP", "Northern Mariana Islands", "北马里亚纳群岛"),
    ("MR", "Mauritania", "毛里塔尼亚"),
    ("MS", "Montserrat", "蒙特塞拉特"),
    ("MU", "Mauritius", "毛里求斯"),
    ("MV", "Maldives", "马尔代夫"),
    ("MW", "Malawi", "马拉维"),
    ("MZ", "Mozambique", "莫桑比克"),
    ("NA", "Namibia", "纳米比亚"),
    ("NC", "New Caledonia", "新喀里多尼亚"),
    ("NE", "Niger", "尼日尔"),
    ("NF", "Norfolk Island", "诺福克岛"),
    ("NI", "Nicaragua", "尼加拉瓜"),
    ("NU", "Niue", "纽埃"),
    ("OM", "Oman", "阿曼"),
    ("PF", "French Polynesia", "法属波利尼西亚"),
    ("PG", "Papua New Guinea", "巴布亚新几内亚"),
    ("PM", "Saint Pierre and Miquelon", "圣皮埃尔和密克隆"),
    ("PN", "Pitcairn", "皮特凯恩群岛"),
    ("PR", "Puerto Rico", "波多黎各"),
    ("PS", "Palestine", "巴勒斯坦"),
    ("PW", "Palau", "帕劳"),
    ("PY", "Paraguay", "巴拉圭"),
    ("QA", "Qatar", "卡塔尔"),
    ("RE", "Réunion", "留尼汪"),
    ("RW", "Rwanda", "卢旺达"),
    ("SB", "Solomon Islands", "所罗门群岛"),
    ("SC", "Seychelles", "塞舌尔"),
    ("SD", "Sudan", "苏丹"),
    ("SH", "Saint Helena", "圣赫勒拿"),
    ("SJ", "Svalbard and Jan Mayen", "斯瓦尔巴群岛"),
    ("SL", "Sierra Leone", "塞拉利昂"),
    ("SM", "San Marino", "圣马力诺"),
    ("SN", "Senegal", "塞内加尔"),
    ("SO", "Somalia", "索马里"),
    ("SR", "Suriname", "苏里南"),
    ("SS", "South Sudan", "南苏丹"),
    ("ST", "São Tomé and Príncipe", "圣多美和普林西比"),
    ("SV", "El Salvador", "萨尔瓦多"),
    ("SX", "Sint Maarten", "荷属圣马丁"),
    ("SY", "Syria", "叙利亚"),
    ("SZ", "Eswatini", "斯威士兰"),
    ("TC", "Turks and Caicos Islands", "特克斯和凯科斯群岛"),
    ("TD", "Chad", "乍得"),
    ("TF", "French Southern Territories", "法属南部领地"),
    ("TG", "Togo", "多哥"),
    ("TJ", "Tajikistan", "塔吉克斯坦"),
    ("TK", "Tokelau", "托克劳"),
    ("TL", "Timor-Leste", "东帝汶"),
    ("TM", "Turkmenistan", "土库曼斯坦"),
    ("TN", "Tunisia", "突尼斯"),
    ("TO", "Tonga", "汤加"),
    ("TT", "Trinidad and Tobago", "特立尼达和多巴哥"),
    ("TV", "Tuvalu", "图瓦卢"),
    ("TZ", "Tanzania", "坦桑尼亚"),
    ("UG", "Uganda", "乌干达"),
    (
        "UM",
        "United States Minor Outlying Islands",
        "美国本土外小岛屿",
    ),
    ("UY", "Uruguay", "乌拉圭"),
    ("VA", "Vatican City", "梵蒂冈"),
    (
        "VC",
        "Saint Vincent and the Grenadines",
        "圣文森特和格林纳丁斯",
    ),
    ("VG", "British Virgin Islands", "英属维尔京群岛"),
    ("VI", "United States Virgin Islands", "美属维尔京群岛"),
    ("VU", "Vanuatu", "瓦努阿图"),
    ("WF", "Wallis and Futuna", "瓦利斯和富图纳"),
    ("WS", "Samoa", "萨摩亚"),
    ("XK", "Kosovo", "科索沃"),
    ("YE", "Yemen", "也门"),
    ("YT", "Mayotte", "马约特"),
    ("ZM", "Zambia", "赞比亚"),
    ("ZW", "Zimbabwe", "津巴布韦"),
];

pub fn translate_country(name: &str) -> String {
    let t = name.trim();
    if t.is_empty() {
        return String::new();
    }
    for (code, en, zh) in COUNTRY_INFO {
        if *code == t || *zh == t || *en == t || en.eq_ignore_ascii_case(t) {
            return (*zh).to_string();
        }
    }
    // Common VPNGate / ip-api / ipinfo English country name aliases (lowercase keys).
    let lower = t.to_lowercase();
    let zh_alias = match lower.as_str() {
        "korea republic of" | "korea, republic of" | "south korea" | "korea" => Some("韩国"),
        "north korea"
        | "korea, democratic people's republic of"
        | "democratic people's republic of korea" => Some("朝鲜"),
        "russian federation" | "russia" => Some("俄罗斯"),
        "viet nam" | "vietnam" => Some("越南"),
        "iran, islamic republic of" | "iran (islamic republic of)" => Some("伊朗"),
        "moldova, republic of" => Some("摩尔多瓦"),
        "united states of america" | "united states (usa)" | "usa" => Some("美国"),
        "united kingdom of great britain and northern ireland" | "great britain" | "britain" => {
            Some("英国")
        }
        "taiwan, province of china" => Some("中国台湾"),
        "hong kong, china"
        | "hong kong sar"
        | "hong kong special administrative region of china" => Some("中国香港"),
        "macau" | "macao, china" => Some("中国澳门"),
        "czech republic" => Some("捷克"),
        "türkiye" | "turkiye" => Some("土耳其"),
        "the netherlands" | "netherlands (the)" | "holland" => Some("荷兰"),
        "congo, democratic republic of the"
        | "congo (drc)"
        | "democratic republic of the congo"
        | "drc" => Some("刚果（金）"),
        "bolivia, plurinational state of" => Some("玻利维亚"),
        "venezuela, bolivarian republic of" => Some("委内瑞拉"),
        "tanzania, united republic of" => Some("坦桑尼亚"),
        "brunei darussalam" => Some("文莱"),
        "syrian arab republic" => Some("叙利亚"),
        "lao people's democratic republic" => Some("老挝"),
        "sao tome and principe" => Some("圣多美和普林西比"),
        "cote d'ivoire" | "cote divoire" => Some("科特迪瓦"),
        "swaziland" => Some("斯威士兰"),
        "palestine, state of" => Some("巴勒斯坦"),
        "macedonia, the former yugoslav republic of" | "macedonia" => Some("北马其顿"),
        _ => None,
    };
    match zh_alias {
        Some(zh) => zh.to_string(),
        None => t.to_string(),
    }
}

pub fn normalize_country_token(token: &str) -> String {
    let t = token.trim();
    if t.is_empty() {
        return String::new();
    }
    if t.len() == 2 && t.chars().all(|c| c.is_ascii_alphabetic()) {
        return t.to_ascii_uppercase();
    }
    for (code, en, zh) in COUNTRY_INFO {
        if en.eq_ignore_ascii_case(t) || *zh == t {
            return (*code).to_string();
        }
    }
    t.to_ascii_uppercase()
}

pub fn country_matches(country_short: &str, country_long_or_zh: &str, filter: &str) -> bool {
    let tokens: Vec<String> = filter
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .map(normalize_country_token)
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return true;
    }
    let cs = country_short.trim().to_ascii_uppercase();
    let input_zh = translate_country(country_long_or_zh).to_uppercase();
    let input_raw = country_long_or_zh.trim().to_uppercase();
    tokens
        .iter()
        .any(|tok| tok == &cs || tok == &input_raw || tok == &input_zh)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn country_matching_works_with_code_and_chinese() {
        assert!(country_matches("JP", "Japan", "jp,kr"));
        assert!(country_matches("JP", "Japan", "日本"));
        assert!(country_matches("KR", "Korea Republic of", "韩国"));
        assert!(!country_matches("US", "United States", "JP"));
        assert!(country_matches("US", "United States", ""));
        assert!(country_matches("BR", "Brazil", "BR"));
    }

    #[test]
    fn all_known_countries_translate_to_chinese_and_cover_new_ones() {
        for (code, en, zh) in COUNTRY_INFO {
            assert_eq!(
                translate_country(en),
                *zh,
                "english name failed for {code} ({en})"
            );
            assert_eq!(translate_country(code), *zh, "code failed for {code}");
            assert_eq!(translate_country(zh), *zh, "idempotency failed for {code}");
            assert!(!zh.is_ascii(), "non-chinese zh entry: {zh}");
        }
        assert_eq!(translate_country("Jordan"), "约旦");
        assert_eq!(translate_country("Grenada"), "格林纳达");
        assert_eq!(translate_country("JO"), "约旦");
        assert_eq!(translate_country("GD"), "格林纳达");
        assert!(country_matches("JO", "约旦", "JO"));
        assert!(country_matches("JO", "约旦", "约旦"));
        assert!(country_matches("JO", "约旦", "Jordan"));
        assert!(!country_matches("JO", "约旦", "US"));
    }
}
