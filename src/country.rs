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
];

pub fn translate_country(name: &str) -> String {
    let t = name.trim();
    for (code, en, zh) in COUNTRY_INFO {
        if *en == t || *code == t {
            return (*zh).to_string();
        }
    }
    // Common VPNGate English variants
    match t {
        "Korea, Republic of" | "Korea Republic of" => "韩国".to_string(),
        "Russian Federation" => "俄罗斯".to_string(),
        "Viet Nam" => "越南".to_string(),
        "Iran, Islamic Republic of" => "伊朗".to_string(),
        "Moldova, Republic of" => "摩尔多瓦".to_string(),
        _ => t.to_string(),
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
}
