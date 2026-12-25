//! A list sorted by address that answers where an address falls in it without a search of the
//! whole list, which misses the cache at every probe when the list covers a large program.

/// What a [`Sorted`] list orders its items by.
pub trait Addressed {
    fn addr(&self) -> u64;
}

impl Addressed for u64 {
    fn addr(&self) -> u64 {
        *self
    }
}

/// A `[start, end)` range, by where it starts.
impl Addressed for (u64, u64) {
    fn addr(&self) -> u64 {
        self.0
    }
}

/// Items in ascending order of address, of which several may share one.
pub struct Sorted<T> {
    items: Vec<T>,
    base: u64,
    /// The span of the addresses is cut into blocks of `1 << shift` bytes, at most one an item.
    shift: u32,
    /// Per block, how many items lie in the blocks before it, and at the end how many there are.
    before: Vec<u32>,
}

impl<T: Addressed> Sorted<T> {
    /// `items` in ascending order.
    pub fn new(items: Vec<T>) -> Sorted<T> {
        let base = items.first().map_or(0, T::addr);
        let span = items.last().map_or(0, |last| last.addr() - base);
        let mut shift = 0;
        while span >> shift > items.len() as u64 {
            shift += 1;
        }
        let mut before = vec![0u32; (span >> shift) as usize + 2];
        for item in &items {
            before[((item.addr() - base) >> shift) as usize + 1] += 1;
        }
        let mut count = 0;
        for block in &mut before {
            count += *block;
            *block = count;
        }
        Sorted { items, base, shift, before }
    }

    /// The index of the first item at `addr` or after it.
    #[inline]
    pub fn first_from(&self, addr: u64) -> usize {
        let Some(offset) = addr.checked_sub(self.base) else { return 0 };
        let block = (offset >> self.shift) as usize;
        let Some(&[from, to]) = self.before.get(block..).and_then(|before| before.first_chunk()) else { return self.items.len() };
        from as usize + self.items[from as usize..to as usize].partition_point(|item| item.addr() < addr)
    }

    /// The first item at `addr`, if there is one.
    #[inline]
    pub fn at(&self, addr: u64) -> Option<&T> {
        self.items.get(self.first_from(addr)).filter(|item| item.addr() == addr)
    }

    /// The last item at `addr` or before it.
    #[inline]
    pub fn last_upto(&self, addr: u64) -> Option<&T> {
        self.items[..self.first_after(addr)].last()
    }

    /// The index of the first item after `addr`.
    #[inline]
    pub fn first_after(&self, addr: u64) -> usize {
        addr.checked_add(1).map_or(self.items.len(), |next| self.first_from(next))
    }
}

impl<T> std::ops::Deref for Sorted<T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.items
    }
}

#[cfg(test)]
mod tests {
    use super::Sorted;

    #[test]
    fn finds_what_a_search_of_the_list_finds() {
        for items in [vec![], vec![7], vec![0, 1, 1, 1, 2, 9, 64, 65, 65, 4000, 4001], vec![5, 6, 7, u64::MAX]] {
            let sorted = Sorted::new(items.clone());
            for addr in (0..70).chain(3990..4010).chain([u64::MAX - 1, u64::MAX]) {
                assert_eq!(sorted.first_from(addr), items.partition_point(|&item| item < addr), "{addr} in {items:?}");
                assert_eq!(sorted.first_after(addr), items.partition_point(|&item| item <= addr), "{addr} in {items:?}");
                assert_eq!(sorted.at(addr).is_some(), items.contains(&addr), "{addr} in {items:?}");
            }
        }
    }
}
