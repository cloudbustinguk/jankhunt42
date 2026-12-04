pub fn tested(x: i32) -> i32 {
    let mut y = x + 1;
    y *= 2; // jh-added
    y += 5; // jh-added
    y
}

pub fn untested(x: i32) -> i32 {
    let mut y = x - 1;
    y *= 3; // jh-added
    y += 7; // jh-added
    y
}

#[cfg(test)]
mod tests {
    #[test]
    fn tested_adds() {
        assert_eq!(super::tested(1), 9);
    }
}
